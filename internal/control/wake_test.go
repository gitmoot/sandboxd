package control

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gitmoot/sandboxd/internal/envd"
	"github.com/gitmoot/sandboxd/internal/vm"
)

// wakeDriver is pausingDriver whose guest ports and tunnels reach a test
// guest that names the path it served; it counts resumes and, with hold,
// keeps each one until hold is closed (resuming receives once per held
// resume).
type wakeDriver struct {
	*pausingDriver
	guest          string
	resumes        atomic.Int32
	hold, resuming chan struct{}
}

func (d *wakeDriver) Resume(ctx context.Context, id string) error {
	d.resumes.Add(1)
	if d.hold != nil {
		d.resuming <- struct{}{}
		<-d.hold
	}
	return d.pausingDriver.Resume(ctx, id)
}

func (d *wakeDriver) dial(ctx context.Context, id string) (net.Conn, error) {
	if instance, ok := d.instance(id); !ok || !instance.Running {
		return nil, vm.ErrNotRunning
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.guest)
}

func (d *wakeDriver) DialPort(ctx context.Context, id string, _ int) (net.Conn, error) {
	return d.dial(ctx, id)
}

func (d *wakeDriver) DialTunnel(ctx context.Context, id string, _ int) (net.Conn, error) {
	return d.dial(ctx, id)
}

type wakeFixture struct {
	s       *Service
	driver  *wakeDriver
	url     string
	id      string
	token   string
	traffic string
}

const wakePort = 8080

func newWakeFixture(t *testing.T, cfg func(*Config), create map[string]any) wakeFixture {
	t.Helper()
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/init" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fmt.Fprint(w, "guest:"+r.URL.Path)
	}))
	t.Cleanup(guest.Close)
	driver := &wakeDriver{pausingDriver: newPausingDriver(), guest: guest.Listener.Addr().String()}
	config := mixedConfig(map[string]Template{"sandboxd-base": {Image: "linux-arm64-envd", Profile: ProfileE2B,
		Aliases: []string{"base"}, EnvdVersion: "0.2.4", Ports: []int{wakePort}}}, 2)
	if cfg != nil {
		cfg(&config)
	}
	s := openAt(t, filepath.Join(t.TempDir(), "ledger.sqlite"), driver, config)
	server := httptest.NewServer(envd.Routes(&envd.Handler{Driver: s.Guests(), Authorizer: s}, envd.NewProxy(s, "sandbox.test", "127.0.0.1"), s.Handler()))
	t.Cleanup(server.Close)
	f := wakeFixture{s: s, driver: driver, url: server.URL}
	if create != nil {
		got := request(t, s, http.MethodPost, "/v2/sandboxes", create)
		if got.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", got.Code, got.Body.String())
		}
		created := decodeBody[struct {
			ID      string `json:"sandboxID"`
			Token   string `json:"envdAccessToken"`
			Traffic string `json:"trafficAccessToken"`
		}](t, got.Body)
		f.id, f.token, f.traffic = created.ID, created.Token, created.Traffic
	}
	return f
}

// call sends a request for the sandbox's guest port (envd's: 49983) through
// the gateway's routing headers, with header set to token when not empty.
func (f wakeFixture) call(t *testing.T, port int, path, header, token string) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, f.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("E2b-Sandbox-Id", f.id)
	r.Header.Set("E2b-Sandbox-Port", fmt.Sprint(port))
	if token != "" {
		r.Header.Set(header, token)
	}
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response, string(body)
}

func (f wakeFixture) envd(t *testing.T, path, token string) (*http.Response, string) {
	t.Helper()
	return f.call(t, envd.EnvdPort, path, "X-Access-Token", token)
}

func (f wakeFixture) port(t *testing.T, token string) (*http.Response, string) {
	t.Helper()
	return f.call(t, wakePort, "/app", "E2b-Traffic-Access-Token", token)
}

func (f wakeFixture) lease(t *testing.T) string {
	t.Helper()
	got := request(t, f.s, http.MethodPost, "/sandboxes/"+f.id+"/tunnel-leases", map[string]int{"port": wakePort, "ttl": 600})
	if got.Code != http.StatusCreated {
		t.Fatalf("mint: %d %s", got.Code, got.Body.String())
	}
	return decodeBody[testLease](t, got.Body).Token
}

// tunnel opens a CONNECT tunnel with lease and, once it is open, requests
// /tunnel through it; it returns the CONNECT status, its refusal header and
// the guest's answer.
func (f wakeFixture) tunnel(t *testing.T, lease string) (int, string, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.url, "http://"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	target := net.JoinHostPort(f.id, strconv.Itoa(wakePort))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nE2b-Tunnel-Access-Token: %s\r\n\r\n", target, target, lease)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return response.StatusCode, response.Header.Get("X-Sandboxd-Refusal"), ""
	}
	fmt.Fprint(conn, "GET /tunnel HTTP/1.1\r\nHost: guest\r\nConnection: close\r\n\r\n")
	inner, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Body.Close()
	body, _ := io.ReadAll(inner.Body)
	return response.StatusCode, "", string(body)
}

func (f wakeFixture) pause(t *testing.T) {
	t.Helper()
	expectStatus(t, f.s, http.MethodPost, "/sandboxes/"+f.id+"/pause", nil, http.StatusNoContent)
}

func expectRefusal(t *testing.T, what string, response *http.Response, body string, status int, code string) {
	t.Helper()
	if response.StatusCode != status || response.Header.Get("X-Sandboxd-Refusal") != code {
		t.Fatalf("%s: %d refusal=%q %s, want %d refusal=%q", what, response.StatusCode, response.Header.Get("X-Sandboxd-Refusal"), body, status, code)
	}
}

// TestPausedSandboxAnswersPausedToItsOwnCredentials: a paused sandbox's own
// envd token, traffic token and tunnel lease (minted before the pause) get
// 409 paused on envd, its guest port and a tunnel, /health keeps 502 with
// the header, any other credential keeps its old refusal, and nothing
// resumes the sandbox.
func TestPausedSandboxAnswersPausedToItsOwnCredentials(t *testing.T) {
	f := newWakeFixture(t, nil, map[string]any{"templateID": "base"})
	lease := f.lease(t)
	f.pause(t)

	response, body := f.envd(t, "/files?path=/tmp/x", f.token)
	expectRefusal(t, "envd, own token", response, body, http.StatusConflict, "paused")
	if body != `{"code":409,"message":"sandbox is paused"}`+"\n" && body != `{"code":409,"message":"sandbox is paused"}` {
		t.Fatalf("envd paused body = %q", body)
	}
	response, body = f.envd(t, "/files?path=/tmp/x", f.traffic)
	expectRefusal(t, "envd, wrong token", response, body, http.StatusUnauthorized, "")
	response, body = f.envd(t, "/health", f.token)
	expectRefusal(t, "health, own token", response, body, http.StatusBadGateway, "paused")
	response, body = f.envd(t, "/health", "not-the-token")
	expectRefusal(t, "health, wrong token", response, body, http.StatusBadGateway, "")

	response, body = f.port(t, f.traffic)
	expectRefusal(t, "port, own traffic token", response, body, http.StatusConflict, "paused")
	if !strings.Contains(body, `"message":"sandbox is paused"`) || !strings.Contains(body, `"port":8080`) {
		t.Fatalf("port paused body = %q", body)
	}
	response, body = f.port(t, f.token)
	expectRefusal(t, "port, envd token as traffic token", response, body, http.StatusForbidden, "")

	if status, code, _ := f.tunnel(t, lease); status != http.StatusConflict || code != "paused" {
		t.Fatalf("tunnel, own lease: %d refusal=%q, want 409 paused", status, code)
	}
	if status, code, _ := f.tunnel(t, "not-a-lease"); status != http.StatusForbidden || code != "" {
		t.Fatalf("tunnel, unknown lease: %d refusal=%q, want 403", status, code)
	}

	if n := f.driver.resumes.Load(); n != 0 {
		t.Fatalf("a sandbox without autoResume was resumed %d times", n)
	}
	if described := describedSandbox(t, f.s, f.id); described.State != "paused" {
		t.Fatalf("sandbox after the paused answers: %+v", described)
	}
	// Resumed, the lease minted before the pause opens a tunnel again.
	expectStatus(t, f.s, http.MethodPost, "/sandboxes/"+f.id+"/resume", nil, http.StatusCreated)
	if status, _, answer := f.tunnel(t, lease); status != http.StatusOK || answer != "guest:/tunnel" {
		t.Fatalf("tunnel after resume: %d %q", status, answer)
	}
}

// TestAutoResumeWakesOnEnvdPortAndTunnel: a sandbox created with autoResume
// resumes on its own envd request, guest port request or tunnel open and
// serves it, with connect's default end time; /health never wakes it.
func TestAutoResumeWakesOnEnvdPortAndTunnel(t *testing.T) {
	f := newWakeFixture(t, nil, map[string]any{"templateID": "base", "autoResume": map[string]any{"enabled": true}})
	lease := f.lease(t)
	for _, c := range []struct {
		route string
		serve func() (int, string)
		want  string
	}{
		{"envd", func() (int, string) { r, body := f.envd(t, "/files?path=/tmp/x", f.token); return r.StatusCode, body }, "guest:/files"},
		{"port", func() (int, string) { r, body := f.port(t, f.traffic); return r.StatusCode, body }, "guest:/app"},
		{"tunnel", func() (int, string) { status, _, body := f.tunnel(t, lease); return status, body }, "guest:/tunnel"},
	} {
		f.pause(t)
		response, body := f.envd(t, "/health", f.token)
		expectRefusal(t, "health of a paused autoResume sandbox", response, body, http.StatusBadGateway, "paused")
		before := f.driver.resumes.Load()
		if status, body := c.serve(); status != http.StatusOK || body != c.want {
			t.Fatalf("%s on a paused autoResume sandbox: %d %q, want 200 %q", c.route, status, body, c.want)
		}
		if n := f.driver.resumes.Load() - before; n != 1 {
			t.Fatalf("%s: %d resumes, want 1", c.route, n)
		}
		described := describedSandbox(t, f.s, f.id)
		if described.State != "running" || described.EndAt.Before(time.Now().Add(250*time.Second)) || described.EndAt.After(time.Now().Add(301*time.Second)) {
			t.Fatalf("%s: woken sandbox %+v, want running for connect's default 300s", c.route, described)
		}
	}
}

// TestConcurrentWakesResumeOnce: requests that reach a paused autoResume
// sandbox together share one resume and are all served.
func TestConcurrentWakesResumeOnce(t *testing.T) {
	f := newWakeFixture(t, nil, map[string]any{"templateID": "base", "autoResume": map[string]any{"enabled": true}})
	f.pause(t)
	f.driver.hold, f.driver.resuming = make(chan struct{}), make(chan struct{}, 8)
	const requests = 5
	var wg sync.WaitGroup
	answers := make(chan string, requests)
	for range requests {
		wg.Go(func() {
			r, body := f.envd(t, "/files?path=/tmp/x", f.token)
			answers <- fmt.Sprint(r.StatusCode, " ", body)
		})
	}
	select {
	case <-f.driver.resuming:
	case <-time.After(5 * time.Second):
		t.Fatal("no wake reached the driver")
	}
	// Give the other requests time to reach the wake in flight.
	time.Sleep(200 * time.Millisecond)
	close(f.driver.hold)
	wg.Wait()
	close(answers)
	for answer := range answers {
		if answer != "200 guest:/files" {
			t.Fatalf("concurrent wake answered %q", answer)
		}
	}
	if n := f.driver.resumes.Load(); n != 1 {
		t.Fatalf("%d concurrent wakes resumed %d times, want once", requests, n)
	}
}

// TestWakeRefusedWhileDraining: a wake is connect's resume, so a draining
// gateway refuses it with the draining code and Retry-After, and the
// sandbox stays paused.
func TestWakeRefusedWhileDraining(t *testing.T) {
	f := newWakeFixture(t, nil, map[string]any{"templateID": "base", "autoResume": map[string]any{"enabled": true}})
	f.pause(t)
	f.s.Drain()
	response, body := f.envd(t, "/files?path=/tmp/x", f.token)
	expectRefusal(t, "envd wake while draining", response, body, http.StatusServiceUnavailable, "draining")
	if response.Header.Get("Retry-After") != "30" {
		t.Fatalf("Retry-After = %q", response.Header.Get("Retry-After"))
	}
	response, body = f.port(t, f.traffic)
	expectRefusal(t, "port wake while draining", response, body, http.StatusServiceUnavailable, "draining")
	if n := f.driver.resumes.Load(); n != 0 || describedSandbox(t, f.s, f.id).State != "paused" {
		t.Fatalf("a draining gateway woke the sandbox (%d resumes)", n)
	}
}

// TestMaxPausedKeepsPausedSandboxesApart: with -max-paused a pause frees a
// running place, a resume needs one (409 capacity when -max-vms run), a
// pause beyond -max-paused is refused (409 paused-capacity), and capacity
// reports the paused counts.
func TestMaxPausedKeepsPausedSandboxesApart(t *testing.T) {
	f := newWakeFixture(t, func(cfg *Config) { cfg.MaxVMs, cfg.MaxPaused = 1, 1 }, nil)
	s := f.s
	first := createE2B(t, s, map[string]any{"templateID": "base"}).ID
	if got := request(t, s, http.MethodPost, "/v2/sandboxes", map[string]any{"templateID": "base"}); got.Code != http.StatusConflict || got.Header().Get("X-Sandboxd-Refusal") != "capacity" {
		t.Fatalf("create beyond -max-vms: %d %q", got.Code, got.Header().Get("X-Sandboxd-Refusal"))
	}
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+first+"/pause", nil, http.StatusNoContent)
	second := createE2B(t, s, map[string]any{"templateID": "base"}).ID

	report := decodeBody[capacityReport](t, request(t, s, http.MethodGet, "/sandboxd/capacity", nil).Body)
	if report.UsedSlots != 1 || report.FreeSlots != 0 || report.Paused != 1 || report.MaxPaused != 1 ||
		len(report.Workers) != 1 || report.Workers[0].Paused != 1 || report.Workers[0].MaxPaused != 1 {
		t.Fatalf("capacity with one running and one paused: %+v", report)
	}

	got := request(t, s, http.MethodPost, "/sandboxes/"+first+"/resume", nil)
	if got.Code != http.StatusConflict || got.Header().Get("X-Sandboxd-Refusal") != "capacity" {
		t.Fatalf("resume with -max-vms running: %d %q %s", got.Code, got.Header().Get("X-Sandboxd-Refusal"), got.Body.String())
	}
	got = request(t, s, http.MethodPost, "/sandboxes/"+second+"/pause", nil)
	if got.Code != http.StatusConflict || got.Header().Get("X-Sandboxd-Refusal") != "paused-capacity" {
		t.Fatalf("pause beyond -max-paused: %d %q %s", got.Code, got.Header().Get("X-Sandboxd-Refusal"), got.Body.String())
	}
	if described := describedSandbox(t, s, second); described.State != "running" {
		t.Fatalf("refused pause left %+v", described)
	}
	expectStatus(t, s, http.MethodDelete, "/sandboxes/"+second, nil, http.StatusNoContent)
	expectStatus(t, s, http.MethodPost, "/sandboxes/"+first+"/resume", nil, http.StatusCreated)

	cfg := mixedConfig(e2bBase, 2)
	cfg.MaxPaused = 1
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "ledger.sqlite"), newPausingDriver(), cfg); err == nil {
		t.Fatal("Open accepted -max-paused without a slot for every running and paused sandbox")
	}
}
