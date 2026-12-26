package envd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// E2BSandboxes is the control plane as the e2b data plane sees it.
type E2BSandboxes interface {
	// IsE2B reports whether id names an e2b-profile sandbox; its envd
	// traffic goes to Proxy, never to the gitmoot-strict Handler.
	IsE2B(id string) bool
	// AuthorizeEnvd is Authorize for an e2b-profile sandbox.
	AuthorizeEnvd(id, token string) bool
	// AuthorizeTraffic is AuthorizeEnvd for the sandbox's traffic access
	// token, which grants its exposed guest ports only.
	AuthorizeTraffic(id, token string) bool
	// EnvdToken re-derives an e2b-profile sandbox's envd access token, to
	// check signed file URLs; ok is false for any other ID.
	EnvdToken(id string) (token string, ok bool)
	// SignedSandbox finds the running e2b-profile sandbox whose envd access
	// token signed, a signed file URL that names no sandbox, was made with.
	SignedSandbox(signed func(token string) bool) (id string, ok bool)
	// Exposes reports whether id's template exposes guest port.
	Exposes(id string, port int) bool
	// DialPort opens a stream to a TCP port of the sandbox's guest loopback
	// over its worker's host-to-guest channel.
	DialPort(ctx context.Context, id string, port int) (net.Conn, error)
	// PausedAccess is asked once AuthorizeEnvd or AuthorizeTraffic refused
	// token (traffic: a traffic access token). When token is the sandbox's
	// own and the sandbox is paused (or being paused or resumed), it
	// returns nil once wake resumed a sandbox created with autoResume, and
	// otherwise the *Refusal to answer: paused, or why the resume was
	// refused. It returns ErrNotPaused for any other sandbox or token: the
	// caller keeps its own refusal.
	PausedAccess(ctx context.Context, id, token string, traffic, wake bool) error
}

// ErrNotPaused is PausedAccess for a sandbox that is not paused, or a token
// that is not its own.
var ErrNotPaused = errors.New("sandbox not paused or token invalid")

// Refusal is a paused sandbox's answer: Status and Message in the route's
// error format, Code as the X-Sandboxd-Refusal header and, when set,
// RetryAfter as Retry-After (docs/compatibility.md).
type Refusal struct {
	Status     int
	Code       string
	Message    string
	RetryAfter string
}

func (r *Refusal) Error() string { return r.Message }

// header sets r's response headers.
func (r *Refusal) header(w http.ResponseWriter) {
	if r.Code != "" {
		w.Header().Set("X-Sandboxd-Refusal", r.Code)
	}
	if r.RetryAfter != "" {
		w.Header().Set("Retry-After", r.RetryAfter)
	}
}

// paused asks PausedAccess about token once a credential check refused it,
// and reports whether the request may go on (the sandbox resumed); refusal
// is set when the answer is the sandbox's, nil when the caller keeps its own.
func (p *Proxy) paused(r *http.Request, id, token string, traffic, wake bool) (resumed bool, refusal *Refusal) {
	err := p.Sandboxes.PausedAccess(r.Context(), id, token, traffic, wake)
	if err == nil {
		return true, nil
	}
	errors.As(err, &refusal)
	return false, refusal
}

// Proxy forwards an e2b sandbox's envd traffic, after sandboxd has checked
// the sandbox's envd access token (or a file URL signed with it), to the
// upstream envd running in the guest, and traffic to the guest ports its
// template exposes (ports.go). Only the envd routes the SDKs use are
// forwarded; envd's internal routes (/init, /freeze, upgrades, ...) are
// reachable by sandboxd alone.
type Proxy struct {
	Sandboxes   E2BSandboxes
	Domain      string
	GatewayHost string
	// PortHosts routes "<port>-<id>.<domain>" hosts to exposed guest ports;
	// it needs wildcard DNS and TLS for *.<domain> in front of sandboxd.
	// Without it guest ports are reached only through the gateway host and
	// E2B's routing headers. envd's own "49983-<id>.<domain>" is always
	// routed.
	PortHosts bool
	// MaxPortStreams caps one sandbox's concurrent guest port requests
	// (WebSocket and other upgraded streams included); 0 means
	// DefaultMaxPortStreams.
	MaxPortStreams int

	proxy, ports *httputil.ReverseProxy
	streamsMu    sync.Mutex
	streams      map[string]int
}

// NewProxy returns a Proxy using one shared upstream transport.
func NewProxy(sandboxes E2BSandboxes, domain, gatewayHost string) *Proxy {
	p := &Proxy{Sandboxes: sandboxes, Domain: domain, GatewayHost: gatewayHost, streams: make(map[string]int)}
	transport := Transport(sandboxes.DialPort)
	p.proxy = &httputil.ReverseProxy{
		Rewrite: func(out *httputil.ProxyRequest) {
			out.Out.URL.Scheme = "http"
			out.Out.URL.Host = out.In.Context().Value(proxyTarget{}).(string)
			out.Out.Host = out.Out.URL.Host
			// envd needs X-Access-Token (its own token check) and
			// Authorization (the Basic user a process or file runs as);
			// sandboxd's routing and credentials are not envd's.
			stripHeaders(out.Out.Header, gatewayHeaders...)
		},
		Transport:      transport,
		ModifyResponse: endStreams,
		// Connect streams and process output must reach the client as
		// envd writes them.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			jsonError(w, http.StatusBadGateway, "sandbox envd is not reachable")
		},
	}
	p.ports = newPortProxy(transport)
	return p
}

type proxyTarget struct{}

// guestHostSuffix marks the internal upstream host of a sandbox's guest
// loopback; it is only ever resolved by Transport.
const guestHostSuffix = ".guest.sandboxd.internal"

// EnvdURL is the base URL Transport resolves to sandbox id's envd.
func EnvdURL(id string) string {
	return "http://" + guestHost(id, EnvdPort)
}

// guestHost is the internal upstream host of port on sandbox id's guest.
func guestHost(id string, port int) string {
	return id + guestHostSuffix + ":" + strconv.Itoa(port)
}

// Transport is an HTTP transport to sandboxes' guest ports: it resolves
// EnvdURL and guestHost hosts through dial and nothing else, and keeps a few
// idle streams per sandbox port.
func Transport(dial func(ctx context.Context, id string, port int) (net.Conn, error)) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			id, ok := strings.CutSuffix(host, guestHostSuffix)
			port, err := strconv.Atoi(portText)
			if !ok || !validSandboxID(id) || err != nil || port < 1 || port > 65535 {
				return nil, errors.New("not a sandbox guest address")
			}
			return dial(ctx, id, port)
		},
		Proxy:                 nil,
		DisableCompression:    true,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

// envdMethod is a Connect procedure name of envd's process and filesystem
// services (Start, ListDir, ...).
var envdMethod = regexp.MustCompile(`^[A-Z][A-Za-z0-9]*$`)

// envdRoute reports whether u names an envd route the SDKs use. It judges
// the path as sent: any percent-encoded byte disqualifies it, so neither
// "." and ".." segments nor escaped names ever reach envd.
func envdRoute(u *url.URL) bool {
	path := u.EscapedPath()
	if path != u.Path {
		return false
	}
	switch path {
	case "/health", "/files", "/files/compose", "/envs":
		return true
	}
	for _, service := range []string{"/process.Process/", "/filesystem.Filesystem/"} {
		if method, ok := strings.CutPrefix(path, service); ok && envdMethod.MatchString(method) {
			return true
		}
	}
	return false
}

// onGateway reports whether r is addressed to the gateway host.
func (p *Proxy) onGateway(r *http.Request) bool {
	return p.GatewayHost != "" && strings.EqualFold(hostName(r.Host), hostName(p.GatewayHost))
}

// target resolves the addressed sandbox and guest port: a wildcard
// "<port>-<id>.<domain>" host (other ports than envd's only with PortHosts),
// or E2B's routing headers on the gateway host.
func (p *Proxy) target(r *http.Request) (string, int, bool) {
	id, port, ok := sandboxHostPort(r.Host, p.Domain)
	if ok && port != EnvdPort && !p.PortHosts {
		ok = false
	}
	if p.onGateway(r) {
		headerID := r.Header.Get("E2b-Sandbox-Id")
		headerPort, err := strconv.Atoi(r.Header.Get("E2b-Sandbox-Port"))
		if err == nil && strconv.Itoa(headerPort) == r.Header.Get("E2b-Sandbox-Port") && headerPort >= 1 && headerPort <= 65535 && validSandboxID(headerID) {
			id, port, ok = headerID, headerPort, true
		}
	}
	return id, port, ok
}

// serve handles r if it is traffic for an e2b sandbox, and reports whether
// it did: envd traffic, guest port traffic, or a signed file URL addressed
// to the gateway host without routing headers (the SDKs build those from
// E2B_SANDBOX_URL, so only the signature names the sandbox).
func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) bool {
	if p == nil {
		return false
	}
	if r.Method == http.MethodConnect {
		p.serveTunnel(w, r)
		return true
	}
	id, port, ok := p.target(r)
	switch {
	case ok && port != EnvdPort:
		p.servePort(w, r, id, port)
		return true
	case !envdRoute(r.URL):
		return false
	case !ok && r.URL.Path == "/files" && r.URL.Query().Has("signature") && p.onGateway(r):
		// Nothing names the sandbox and nothing has proven a token yet, so
		// a signature that cannot be valid, or one that has expired, is
		// refused before any sandbox is looked at.
		switch wellFormed, expired := signatureShape(r); {
		case !wellFormed:
			return false
		case expired:
			jsonError(w, http.StatusUnauthorized, "signature is already expired")
			return true
		}
		id, ok = p.Sandboxes.SignedSandbox(func(token string) bool {
			valid, _ := fileSignature(r, token)
			return valid
		})
	}
	if !ok || !p.Sandboxes.IsE2B(id) {
		return false
	}
	if status, message, token := p.authorized(r, id); status != 0 {
		// A valid token of a paused sandbox gets the paused answer, or
		// wakes a sandbox created with autoResume; a health check never
		// wakes one.
		health := r.URL.Path == "/health"
		var refusal *Refusal
		if token != "" {
			var resumed bool
			if resumed, refusal = p.paused(r, id, token, false, !health); resumed {
				status = 0
			}
		}
		switch {
		case status == 0:
		case health:
			// As Handler: E2B's edge answers 502 for a sandbox it cannot
			// reach, which the SDKs' is_running reads as "not running".
			if refusal != nil {
				refusal.header(w)
			}
			jsonError(w, http.StatusBadGateway, "sandbox not running")
			return true
		case refusal != nil:
			refusal.header(w)
			jsonError(w, refusal.Status, refusal.Message)
			return true
		default:
			jsonError(w, status, message)
			return true
		}
	}
	ctx := context.WithValue(r.Context(), proxyTarget{}, guestHost(id, EnvdPort))
	r = r.WithContext(ctx)
	// Connect streams read the request while the response streams, and envd
	// may answer any other call while the end of its body is still being
	// forwarded: outside full-duplex mode net/http closes that body when it
	// writes the answer's head, which can cut the answer.
	serveFullDuplex(p.proxy, w, r)
	return true
}

// serveFullDuplex runs proxy for r in full-duplex mode (the request body
// is read while the response streams) and closes the request body before
// it returns. In full-duplex mode net/http leaves an unread body (an
// upstream that refused or dropped the request) to its post-handler Close;
// that Close reads the body to its end, which starts the connection's
// background read after the server stopped it, and the next request's read
// then panics ("invalid concurrent Body.Read call") and drops the client's
// keep-alive connection. Closed here, the server stops that background read
// as usual; the response is flushed first, as the server would, so a client
// never waits on it while its body is drained. A hijacked connection (an
// upgraded stream, such as a WebSocket, which has already ended) belongs to
// the proxy and is left alone: flushing it would panic.
//
// That Close gives up on a body with maxDrainBytes or more left and drops
// the connection. Outside full-duplex mode net/http announces this; here
// duplexWriter does, so a client never reuses a connection about to close. A
// chunked body whose end was not read counts as one, however small: its rest
// is unknown.
func serveFullDuplex(proxy http.Handler, w http.ResponseWriter, r *http.Request) {
	_ = http.NewResponseController(w).EnableFullDuplex()
	tracked := &duplexWriter{ResponseWriter: w}
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody {
		tracked.body = &countedBody{ReadCloser: r.Body, length: r.ContentLength}
		r = r.WithContext(r.Context())
		r.Body = tracked.body
	}
	proxy.ServeHTTP(tracked, r)
	if tracked.hijacked {
		return
	}
	_ = http.NewResponseController(w).Flush()
	_ = r.Body.Close()
}

// maxDrainBytes is net/http's maxPostHandlerReadBytes: the most it reads of
// an unread request body to keep the connection. With exactly that much
// unread, Go before 1.26.11 drops the connection and later releases keep it.
const maxDrainBytes = 256 << 10

// countedBody counts what is read of a request body. The proxy's transport
// may still read it while the response is written.
type countedBody struct {
	io.ReadCloser
	length int64 // declared, or -1
	read   atomic.Int64
	ended  atomic.Bool
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.read.Add(int64(n))
	if err == io.EOF {
		b.ended.Store(true)
	}
	return n, err
}

// mayDrop reports whether net/http may drop the connection over what is
// still unread. With no declared length that is unknown until the end.
func (b *countedBody) mayDrop() bool {
	if b.length < 0 {
		return !b.ended.Load()
	}
	return b.length-b.read.Load() >= maxDrainBytes
}

// duplexWriter announces "Connection: close" with the response's head when
// the unread request body may cost the connection, and records whether the
// handler hijacked it. It implements Hijack itself, so
// http.ResponseController reaches it before unwrapping; everything else
// unwraps to the server's ResponseWriter.
type duplexWriter struct {
	http.ResponseWriter
	body     *countedBody // nil: no body, or not HTTP/1
	hijacked bool
}

func (h *duplexWriter) WriteHeader(status int) {
	if status >= 200 && h.body != nil && h.body.mayDrop() {
		h.Header().Set("Connection", "close")
	}
	h.ResponseWriter.WriteHeader(status)
}

func (h *duplexWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err == nil {
		h.hijacked = true
	}
	return conn, rw, err
}

func (h *duplexWriter) Unwrap() http.ResponseWriter { return h.ResponseWriter }

const unauthorizedEnvd = "unauthorized access, please provide a valid access token or method signing if supported"

// authorized checks the envd access token, or for a file transfer without
// one, a URL signature made with it (E2B's v1 signing). It returns 0, or the
// refusal's status and message (envd's own for an expired signature) and the
// token AuthorizeEnvd refused, if it got that far, for PausedAccess.
func (p *Proxy) authorized(r *http.Request, id string) (int, string, string) {
	if token := r.Header.Get("X-Access-Token"); token != "" {
		if p.Sandboxes.AuthorizeEnvd(id, token) {
			return 0, "", ""
		}
		return http.StatusUnauthorized, unauthorizedEnvd, token
	}
	if r.URL.Path != "/files" || r.Method != http.MethodGet && r.Method != http.MethodPost {
		return http.StatusUnauthorized, unauthorizedEnvd, ""
	}
	token, ok := p.Sandboxes.EnvdToken(id)
	if !ok {
		return http.StatusUnauthorized, unauthorizedEnvd, ""
	}
	valid, expired := fileSignature(r, token)
	switch {
	case !valid:
		return http.StatusUnauthorized, unauthorizedEnvd, ""
	case expired:
		return http.StatusUnauthorized, "signature is already expired", ""
	case !p.Sandboxes.AuthorizeEnvd(id, token):
		return http.StatusUnauthorized, unauthorizedEnvd, token
	}
	return 0, "", ""
}

// signatureLength is the length of a v1 file URL signature: "v1_" and the
// unpadded base64 of a SHA-256.
const signatureLength = len("v1_") + 43

// signatureShape checks a file URL signature without any token: wellFormed
// reports a v1 signature of the right length with a numeric expiration (if
// any), expired one whose expiration has passed.
func signatureShape(r *http.Request) (wellFormed, expired bool) {
	query := r.URL.Query()
	signature := query.Get("signature")
	if len(signature) != signatureLength || !strings.HasPrefix(signature, "v1_") {
		return false, false
	}
	if expiration := query.Get("signature_expiration"); expiration != "" {
		unix, err := strconv.ParseInt(expiration, 10, 64)
		if err != nil {
			return false, false
		}
		return true, unix < time.Now().Unix()
	}
	return true, false
}

// fileSignature checks signature=v1_<b64(sha256(path:op:user:token[:exp]))>
// as envd does: valid reports a signature made with token, expired one whose
// signature_expiration has passed.
func fileSignature(r *http.Request, token string) (valid, expired bool) {
	query := r.URL.Query()
	signature := query.Get("signature")
	if signature == "" {
		return false, false
	}
	operation := "read"
	if r.Method == http.MethodPost {
		operation = "write"
	}
	raw := strings.Join([]string{query.Get("path"), operation, query.Get("username"), token}, ":")
	if expiration := query.Get("signature_expiration"); expiration != "" {
		unix, err := strconv.ParseInt(expiration, 10, 64)
		if err != nil {
			return false, false
		}
		expired = unix < time.Now().Unix()
		raw += ":" + expiration
	}
	sum := sha256.Sum256([]byte(raw))
	expected := "v1_" + base64.RawStdEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1, expired
}

// endStreams makes a Connect streaming response whose envd connection breaks
// at a message boundary (the VM was destroyed) end with an "unavailable"
// end-of-stream message, as E2B's proxy does, instead of a truncated body.
func endStreams(response *http.Response) error {
	if strings.HasPrefix(response.Header.Get("Content-Type"), "application/connect+") {
		response.Body = &connectStream{body: response.Body}
	}
	return nil
}

// connectStream tracks Connect envelopes (1 flag byte, 4 length bytes,
// payload) so it knows whether a read error falls between messages.
type connectStream struct {
	body    io.ReadCloser
	header  [5]byte
	inHead  int    // header bytes seen of the current envelope
	left    uint32 // payload bytes still due
	ended   bool   // an end-of-stream envelope was forwarded
	trailer []byte // the synthesized end-of-stream envelope still to return
	done    bool
}

const streamEndFlag = 0x02

func (c *connectStream) Read(p []byte) (int, error) {
	if c.trailer != nil {
		n := copy(p, c.trailer)
		if c.trailer = c.trailer[n:]; len(c.trailer) == 0 {
			c.trailer, c.done = nil, true
		}
		return n, nil
	}
	if c.done {
		return 0, io.EOF
	}
	n, err := c.body.Read(p)
	c.track(p[:n])
	if err != nil && !errors.Is(err, io.EOF) && n == 0 && !c.ended && c.inHead == 0 && c.left == 0 {
		payload, _ := json.Marshal(map[string]any{"error": map[string]string{
			"code": "unavailable", "message": "the sandbox envd connection ended before the stream completed"}})
		c.trailer = append([]byte{streamEndFlag, 0, 0, 0, 0}, payload...)
		binary.BigEndian.PutUint32(c.trailer[1:5], uint32(len(payload)))
		return c.Read(p)
	}
	return n, err
}

func (c *connectStream) track(data []byte) {
	for len(data) > 0 {
		if c.left > 0 {
			step := min(uint32(len(data)), c.left)
			c.left -= step
			data = data[step:]
			continue
		}
		c.header[c.inHead] = data[0]
		c.inHead++
		data = data[1:]
		if c.inHead == len(c.header) {
			c.inHead = 0
			c.left = binary.BigEndian.Uint32(c.header[1:])
			c.ended = c.ended || c.header[0]&streamEndFlag != 0
		}
	}
}

func (c *connectStream) Close() error { return c.body.Close() }

// jsonError is envd's error body.
func jsonError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{status, message})
}
