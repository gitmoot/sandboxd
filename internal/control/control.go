// Package control exposes the pinned Gitmoot E2B control-plane subset.
package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gitmoot/sandboxd/internal/store"
	"github.com/gitmoot/sandboxd/internal/vm"
	"github.com/gitmoot/sandboxd/internal/worker"
)

// Config fixes the permitted VM shapes, templates and public guest domain.
//
// The local fields (TemplateID, Image, WorkerID, CPUs, MemoryMiB, MaxVMs,
// Slots, Arch, DriverName) describe the in-process driver passed to Open, as
// in a single-worker deployment. Slots are that worker's dedicated guest
// networks, each used by at most one VM at a time; MaxVMs may not exceed
// them. Workers adds enrolled remote workers, which declare their own shape.
type Config struct {
	APIKey, TemplateID, Image, Domain, WorkerID string
	CPUs, MemoryMiB, MaxVMs                     int
	MaxTTL                                      time.Duration
	Slots                                       []string
	// Arch is the local worker's guest architecture; "" means runtime.GOARCH.
	Arch string
	// DriverName labels the local driver in capacity reports; "" means "local".
	DriverName string
	// Templates are the further operator-registered templates by ID: the
	// architecture each requires, its profile and aliases, and the image the
	// local worker serves it from, if any. The local TemplateID is a
	// gitmoot-strict template requiring Arch. A worker is never scheduled a
	// template it declares for another architecture.
	Templates map[string]Template
	// ReadyTimeout bounds a new e2b sandbox's template start and ready
	// commands; 0 means DefaultReadyTimeout.
	ReadyTimeout time.Duration
	// TokenSecret derives e2b-profile envd tokens (HMAC-SHA256 over the
	// sandbox ID), so connect can return the same token again while the
	// ledger keeps only its hash. Required with any e2b template.
	TokenSecret []byte
	// Workers are enrolled remote workers, in scheduling-preference order
	// after the local worker.
	Workers []Remote
	// Volumes, when set, serves E2B's volume API and volumeMounts from the
	// local driver's durable volumes; nil refuses both (501) as unsupported.
	// A sandbox with a volume runs only on the local worker.
	Volumes vm.Volumes
	// Egress, when set, accepts E2B's allow_internet_access and network
	// allowOut/denyOut at create and serves PUT /sandboxes/{id}/network from
	// the local driver's per-sandbox egress policies, and
	// allow_internet_access false on a gitmoot-strict create; nil refuses all
	// of them (501, the strict create 400). A sandbox with a policy runs only
	// on the local worker.
	Egress vm.EgressPolicies
	// PauseRetention is how long a paused sandbox is kept before it is
	// destroyed; 0 means DefaultPauseRetention. Pause and resume are served
	// only when the local driver can pause (vm.Pauser).
	PauseRetention time.Duration
	// MaxPaused, when above 0, keeps paused sandboxes of the local worker
	// apart from its MaxVMs: they hold up to MaxPaused further slots
	// (Slots must cover MaxVMs+MaxPaused), a pause beyond it is refused and
	// a resume needs one of MaxVMs free. 0 counts a paused sandbox against
	// MaxVMs, like a running one.
	MaxPaused int
}

// Remote is one enrolled worker reached through its own transport.
type Remote struct {
	ID     string
	Member worker.Member
}

type Service struct {
	// mu guards the ledger, worker state and busy set. It is never held across
	// a worker call, so one slow or partitioned worker cannot stall the rest.
	mu        sync.Mutex
	ledger    *store.Store
	cfg       Config
	templates *registry
	tokenKey  []byte
	workers   []*member
	byID      map[string]*member
	// localMember is the gateway's own driver, nil for a gateway without one.
	localMember *member
	// localMemory is the local driver's host memory report, nil when the
	// driver has none (vm.HostMemoryReporter).
	localMemory vm.HostMemoryReporter
	// busy marks rows whose worker call (Create or Destroy) is in flight. They
	// are not judged by reconciliation or listed until the call settles; the
	// channel is closed when it does.
	busy    map[string]chan struct{}
	apiHash [32]byte
	stop    chan struct{}
	done    chan struct{}
	// signers holds the envd token of every running e2b sandbox, so a
	// signed file URL that names no sandbox is matched without the ledger
	// or mu (SignedSandbox). signersMu is taken after mu, never before.
	signersMu sync.RWMutex
	signers   map[string]string
	// volumes is Config.Volumes: nil when volumes are off.
	volumes vm.Volumes
	// egress is Config.Egress: nil when egress policies are off.
	egress              vm.EgressPolicies
	tunnels             tunnelLeases
	volumeTransferSlots chan struct{}
	// pauser is the local driver's pause and resume, nil when it has none:
	// pause and resume are then refused (501).
	pauser vm.Pauser
	// lifecycle tracks every pause and resume in flight, explicit or
	// started by reconciliation at a sandbox's end time; Close waits for
	// them before it closes the ledger. closing (guarded by mu, set before
	// that wait) refuses new ones from every caller, so no Add follows it.
	lifecycle sync.WaitGroup
	closing   bool
	// draining (guarded by mu) refuses every new sandbox; see Drain.
	draining bool
	// wakes (guarded by mu) is the auto-resume in flight per sandbox, which
	// concurrent requests for it wait on instead of resuming again.
	wakes map[string]*wakeCall
}

// Open creates the durable ledger before accepting any VM allocations. The
// background sweep enrolls workers and reaps expired VMs even without incoming
// HTTP requests. driver may be nil for a gateway that runs no local VMs.
func Open(ctx context.Context, path string, driver vm.Driver, cfg Config) (*Service, error) {
	if cfg.APIKey == "" || cfg.Domain == "" || strings.ContainsAny(cfg.Domain, "/:*? #@\t\r\n") ||
		cfg.MaxTTL < time.Second || cfg.MaxTTL/time.Second > math.MaxInt32 || cfg.ReadyTimeout < 0 || cfg.PauseRetention < 0 || cfg.MaxPaused < 0 {
		return nil, errors.New("invalid sandbox control configuration")
	}
	if cfg.MaxPaused > 0 && (driver == nil || cfg.MaxVMs+cfg.MaxPaused > len(cfg.Slots)) {
		return nil, errors.New("max paused sandboxes need a local driver with a slot network for every running and paused sandbox")
	}
	if driver == nil && len(cfg.Workers) == 0 {
		return nil, errors.New("sandbox control needs a local driver or an enrolled worker")
	}
	if cfg.Volumes != nil && driver == nil {
		return nil, errors.New("volumes need a local driver: they are never placed on an enrolled worker")
	}
	if cfg.Egress != nil && driver == nil {
		return nil, errors.New("egress policies need a local driver: they are never enforced by an enrolled worker")
	}
	if err := ValidateTemplateShapes(cfg.TemplateID, cfg.Templates); err != nil {
		return nil, err
	}
	extra := maps.Clone(cfg.Templates)
	primaryID, primaryImage, localArch := "", "", ""
	var members []*member
	if driver != nil {
		if cfg.Arch == "" {
			cfg.Arch = runtime.GOARCH
		}
		if cfg.DriverName == "" {
			cfg.DriverName = "local"
		}
		if strings.TrimSpace(cfg.TemplateID) == "" || strings.TrimSpace(cfg.Image) == "" ||
			cfg.CPUs > math.MaxInt32 || cfg.MemoryMiB > math.MaxInt32 {
			return nil, errors.New("invalid sandbox control configuration")
		}
		for i, slot := range cfg.Slots {
			if strings.TrimSpace(slot) == "" || slices.Contains(cfg.Slots[:i], slot) {
				return nil, errors.New("sandbox network slots must be distinct and non-empty")
			}
		}
		// The local template may also be registered (for its architecture
		// only); it is always the gitmoot-strict primary.
		if template, ok := extra[cfg.TemplateID]; ok {
			if template.Arch != "" && template.Arch != cfg.Arch {
				return nil, fmt.Errorf("template %q is registered for %s but the local worker runs %s", cfg.TemplateID, template.Arch, cfg.Arch)
			}
			if template.Image != "" && template.Image != cfg.Image || template.Profile != "" && template.Profile != ProfileStrict ||
				len(template.Aliases) != 0 || template.EnvdVersion != "" {
				return nil, fmt.Errorf("template %q is the local gitmoot-strict template; register only its architecture", cfg.TemplateID)
			}
			delete(extra, cfg.TemplateID)
		}
		primaryID, primaryImage, localArch = cfg.TemplateID, cfg.Image, cfg.Arch
		decl := worker.Declaration{ID: cfg.WorkerID, Arch: cfg.Arch, Driver: cfg.DriverName,
			Templates: Declared(cfg.TemplateID, cfg.Image, extra), CPUs: cfg.CPUs, MemoryMiB: cfg.MemoryMiB,
			MaxVMs: cfg.MaxVMs, Slots: slices.Clone(cfg.Slots)}
		if err := decl.Validate(); err != nil {
			return nil, fmt.Errorf("invalid sandbox control configuration: %w", err)
		}
		members = append(members, newMember(cfg.WorkerID, worker.Local(driver, decl), true))
	}
	templates, err := newRegistry(primaryID, primaryImage, localArch, extra)
	if err != nil {
		return nil, err
	}
	if templates.e2b && len(cfg.TokenSecret) < 32 {
		return nil, errNoTokenSecret
	}
	// Hardening is the Firecracker guest init: only the local worker, with
	// an image for the template, can honour it. Refuse it at startup rather
	// than every create.
	for _, id := range slices.Sorted(maps.Keys(templates.byID)) {
		if !templates.byID[id].Hardened {
			continue
		}
		switch {
		case driver == nil || templates.byID[id].Image == "":
			return nil, fmt.Errorf("hardened template %q needs an image for the local worker: it never runs on an enrolled worker", id)
		case !bootsHardened(driver):
			return nil, fmt.Errorf("hardened template %q needs a driver that boots hardened guests (firecracker); the %s driver does not", id, cfg.DriverName)
		}
	}
	for _, remote := range cfg.Workers {
		if remote.Member == nil || !validWorkerID(remote.ID) {
			return nil, fmt.Errorf("invalid enrolled worker %q", remote.ID)
		}
		for _, existing := range members {
			if existing.id == remote.ID {
				return nil, fmt.Errorf("worker %q is enrolled twice", remote.ID)
			}
		}
		members = append(members, newMember(remote.ID, remote.Member, false))
	}
	ledger, err := store.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	s := &Service{ledger: ledger, cfg: cfg, templates: templates, tokenKey: slices.Clone(cfg.TokenSecret), workers: members, byID: make(map[string]*member, len(members)),
		busy: make(map[string]chan struct{}), apiHash: sha256.Sum256([]byte(cfg.APIKey)), stop: make(chan struct{}), done: make(chan struct{}),
		signers: make(map[string]string), volumes: cfg.Volumes, egress: cfg.Egress, wakes: make(map[string]*wakeCall)}
	s.volumeTransferSlots = make(chan struct{}, vm.MaxVolumeTransfers)
	rows, err := ledger.Active(ctx)
	if err != nil {
		_ = ledger.Close()
		return nil, err
	}
	for _, row := range rows {
		if keepsCredentials(row.State) && rowProfile(row.Profile) == ProfileE2B {
			s.indexSigner(row.ID)
		}
	}
	for _, m := range members {
		s.byID[m.id] = m
		if m.local {
			s.localMember = m
		}
	}
	if reporter, ok := driver.(vm.HostMemoryReporter); ok {
		s.localMemory = reporter
	}
	if pauser, ok := driver.(vm.Pauser); ok {
		s.pauser = pauser
	}
	if s.cfg.PauseRetention == 0 {
		s.cfg.PauseRetention = DefaultPauseRetention
	}
	s.cfg.APIKey = "" // never retain a second plaintext copy of the control key
	s.cfg.Workers, s.cfg.Templates, s.cfg.TokenSecret, s.cfg.Volumes = nil, nil, nil, nil
	go s.sweep()
	return s, nil
}

func bootsHardened(driver vm.Driver) bool {
	_, ok := driver.(vm.HardenedBooter)
	return ok
}

// setState records row id's state. A row that leaves the running and paused
// states revokes its tunnel leases and leaves the signed-URL index; one
// that starts pausing only ends its open tunnel streams. A paused sandbox's
// leases and signed URLs stay valid so they get the paused answer, or wake
// a sandbox created with autoResume.
func (s *Service) setState(ctx context.Context, id, state string) error {
	err := s.ledger.SetState(ctx, id, state)
	switch {
	case state == "pausing":
		s.endTunnelStreams(id)
	case !keepsCredentials(state):
		s.revokeSandboxTunnels(id)
		s.signersMu.Lock()
		delete(s.signers, id)
		s.signersMu.Unlock()
	}
	return err
}

// keepsCredentials reports whether a row in state keeps its tunnel leases
// and signed-URL index entry: running, or paused, pausing or resuming.
func keepsCredentials(state string) bool {
	return state == "running" || pausedState(state)
}

// pausedState reports whether state is paused or on the way in or out.
func pausedState(state string) bool {
	return state == "paused" || state == "pausing" || state == "resuming"
}

// indexSigner adds running (or paused) e2b sandbox id to the signed-URL
// index.
func (s *Service) indexSigner(id string) {
	token := s.envdToken(id)
	s.signersMu.Lock()
	s.signers[id] = token
	s.signersMu.Unlock()
}

// markBusy records that a worker call on row id is in flight. Callers hold
// s.mu and have checked that id is not busy.
func (s *Service) markBusy(id string) {
	if s.busy[id] == nil {
		s.busy[id] = make(chan struct{})
	}
}

// clearBusy records that the call on row id settled and wakes its waiters.
// Callers hold s.mu.
func (s *Service) clearBusy(id string) {
	if settled := s.busy[id]; settled != nil {
		close(settled)
		delete(s.busy, id)
	}
}

// Close refuses new pauses and resumes, stops the sweep, waits for those in
// flight to settle their rows, then closes the ledger.
func (s *Service) Close() error {
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.closeTunnels()
	close(s.stop)
	<-s.done
	s.lifecycle.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ledger.Close()
}

func (s *Service) sweep() {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), workerTimeout)
		s.reconcileAll(ctx)
		cancel()
		select {
		case <-s.stop:
			return
		case <-ticker.C:
		}
	}
}

// Authorize demands a current positive VM inventory observation from the
// sandbox's worker under its current lease, a live unexpired ledger row, the
// newest job attempt, and the sandbox-scoped token. Inconclusive inventory, a
// stopped VM or an offline worker never grants guest access.
//
// It grants only gitmoot-strict sandboxes; an e2b-profile sandbox's envd is
// reached through AuthorizeEnvd and the e2b proxy alone.
func (s *Service) Authorize(id, token string) bool {
	return s.authorize(id, token, ProfileStrict)
}

func (s *Service) authorize(id, token string, profile Profile) bool {
	if !validID(id) || token == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.mu.Lock()
	row, m, err := s.owned(ctx, id)
	s.mu.Unlock()
	if err != nil || row.State != "running" || !time.Now().Before(row.Ends) || rowProfile(row.Profile) != profile {
		return false
	}
	hash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(row.TokenHash, hash[:]) != 1 {
		return false
	}
	observed, err := m.api.List(ctx)
	if err != nil {
		return false
	}
	matches := 0
	running := false
	for _, instance := range observed {
		if instance.ID == id {
			matches++
			running = instance.Running
		}
	}
	return matches == 1 && running
}

// owned returns a sandbox's row and worker only while the row is the newest
// attempt of its job and was proven present under the worker's current lease.
// Callers hold s.mu.
func (s *Service) owned(ctx context.Context, id string) (store.Row, *member, error) {
	row, err := s.ledger.Get(ctx, id)
	if err != nil {
		return store.Row{}, nil, err
	}
	m := s.byID[row.WorkerID]
	if m == nil || !m.online || m.lease == 0 || row.Lease != m.lease {
		return store.Row{}, nil, errors.New("sandbox owner is not the current worker lease")
	}
	current, err := s.ledger.Current(ctx, row)
	if err != nil || !current {
		return store.Row{}, nil, errors.New("sandbox owner superseded")
	}
	return row, m, nil
}

// Abort revokes a canceled/failed guest execution before tearing down its VM.
// Failure leaves the reservation unknown for the periodic reconciliation sweep.
func (s *Service) Abort(ctx context.Context, id, token string) error {
	if !validID(id) || token == "" {
		return errors.New("invalid sandbox capability")
	}
	s.mu.Lock()
	row, err := s.ledger.Get(ctx, id)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	m := s.byID[row.WorkerID]
	hash := sha256.Sum256([]byte(token))
	if row.State != "running" || m == nil || subtle.ConstantTimeCompare(row.TokenHash, hash[:]) != 1 {
		s.mu.Unlock()
		return errors.New("sandbox capability is no longer active")
	}
	stateErr := s.setState(ctx, id, "unknown")
	s.markBusy(id)
	s.mu.Unlock()
	destroyCtx, cancel := context.WithTimeout(ctx, workerSlowTimeout)
	destroyErr := m.api.Destroy(destroyCtx, id)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearBusy(id)
	if destroyErr != nil {
		return errors.Join(stateErr, destroyErr)
	}
	return errors.Join(stateErr, s.setState(ctx, id, "gone"))
}

func (s *Service) Handler() http.Handler { return http.HandlerFunc(s.serve) }

func (s *Service) serve(w http.ResponseWriter, r *http.Request) {
	keys := r.Header.Values("X-API-Key")
	if len(keys) != 1 || subtle.ConstantTimeCompare(s.apiHash[:], hashKey(keys[0])) != 1 {
		s.fail(w, s.templates.sharedProfile(), http.StatusUnauthorized, "unauthorized")
		return
	}
	path := r.URL.Path
	if s.templates.e2b && s.serveTunnelLeases(w, r) {
		return
	}
	if path == "/sandboxes" && r.Method == http.MethodPost {
		s.create(w, r)
		return
	}
	if path == "/v2/sandboxes" && r.Method == http.MethodGet {
		s.list(w, r)
		return
	}
	if path == "/sandboxd/capacity" && r.Method == http.MethodGet {
		s.capacity(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(path, "/sandboxd/workers/"); ok && r.Method == http.MethodPost {
		if id, ok := strings.CutSuffix(rest, "/forget"); ok {
			s.forget(w, r, id)
			return
		}
	}
	// Without an e2b template the v2 create and connect routes do not exist,
	// exactly as before profiles: every such request is the plain route miss.
	if path == "/v2/sandboxes" && r.Method == http.MethodPost && s.templates.e2b {
		s.createV2(w, r)
		return
	}
	if rest, ok := strings.CutPrefix(path, "/v2/sandboxes/"); ok && s.templates.e2b {
		id, action, _ := strings.Cut(rest, "/")
		if validID(id) && action == "connect" && r.Method == http.MethodPost {
			s.connect(w, r, id)
			return
		}
		if validID(id) && action == "logs" && r.Method == http.MethodGet {
			s.logs(w, r, id, true)
			return
		}
		s.notFound(w, r)
		return
	}
	// So do the e2b-only routes below: logs, the alias lookup, the volume API
	// when configured (volumes.go) and the explicit refusals of unsupported
	// E2B features (refusals.go).
	if s.templates.e2b {
		if alias, ok := strings.CutPrefix(path, "/templates/aliases/"); ok && r.Method == http.MethodGet && alias != "" && !strings.Contains(alias, "/") {
			s.templateAlias(w, alias)
			return
		}
		if s.volumes != nil && s.serveVolumes(w, r) {
			return
		}
		if reason := apiRefusal(r); reason != "" {
			s.refuse(w, reason)
			return
		}
		if rest, ok := strings.CutPrefix(path, "/sandboxes/"); ok {
			id, action, _ := strings.Cut(rest, "/")
			// With egress policies, network updates are served (egress.go);
			// without, they stay refused below.
			if s.egress != nil && action == "network" {
				if r.Method != http.MethodPut {
					w.Header().Set("Allow", http.MethodPut)
					s.fail(w, ProfileE2B, http.StatusMethodNotAllowed, "method not allowed")
					return
				}
				s.updateNetwork(w, r, id)
				return
			}
			// With a pausing local driver, pause and resume are served
			// (pause.go); without, they stay refused below.
			if s.pauser != nil && (action == "pause" || action == "resume") {
				if r.Method != http.MethodPost {
					w.Header().Set("Allow", http.MethodPost)
					s.fail(w, ProfileE2B, http.StatusMethodNotAllowed, "method not allowed")
					return
				}
				if action == "pause" {
					s.pause(w, r, id)
				} else {
					s.resume(w, r, id)
				}
				return
			}
			if reason := sandboxRefusal(action); reason != "" {
				if !s.refusable(w, r, id) {
					return
				}
				s.refuse(w, reason)
				return
			}
			if validID(id) && action == "logs" && r.Method == http.MethodGet {
				s.logs(w, r, id, false)
				return
			}
		}
	}
	if !strings.HasPrefix(path, "/sandboxes/") {
		s.notFound(w, r)
		return
	}
	parts := strings.Split(strings.TrimPrefix(path, "/sandboxes/"), "/")
	if len(parts) < 1 || !validID(parts[0]) {
		s.notFound(w, r)
		return
	}
	id := parts[0]
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			s.get(w, r, id)
		case http.MethodDelete:
			s.delete(w, r, id)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
		return
	}
	if len(parts) == 2 && parts[1] == "timeout" && r.Method == http.MethodPost {
		s.renew(w, r, id)
		return
	}
	if len(parts) == 2 && parts[1] == "metrics" && r.Method == http.MethodGet {
		s.metrics(w, r, id)
		return
	}
	s.notFound(w, r)
}

// notFound answers an unrouted path or malformed sandbox ID: the SDKs parse
// the JSON error and treat a 404 kill as "already gone".
func (s *Service) notFound(w http.ResponseWriter, r *http.Request) {
	if s.templates.sharedProfile() != ProfileE2B {
		http.NotFound(w, r)
		return
	}
	s.fail(w, ProfileE2B, http.StatusNotFound, "not found")
}

func hashKey(key string) []byte {
	hash := sha256.Sum256([]byte(key))
	return hash[:]
}

func validID(id string) bool {
	if len(id) != 41 || !strings.HasPrefix(id, "sandboxd-") {
		return false
	}
	for _, char := range id[9:] {
		if char < '0' || char > '9' && (char < 'a' || char > 'f') {
			return false
		}
	}
	return true
}

func randomHex(bytes int) (string, error) {
	value := make([]byte, bytes)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

type createRequest struct {
	TemplateID string            `json:"templateID"`
	Timeout    int64             `json:"timeout"`
	AutoPause  bool              `json:"autoPause"`
	Secure     bool              `json:"secure"`
	Metadata   map[string]string `json:"metadata"`
	EnvVars    map[string]string `json:"envVars"`
	// AllowInternetAccess is absent or false; see strictEgress.
	AllowInternetAccess json.RawMessage `json:"allow_internet_access"`
}

type timeoutRequest struct {
	Timeout int64 `json:"timeout"`
}

func decode(w http.ResponseWriter, r *http.Request, value any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	return decoder.Decode(new(any)) // must be EOF, not a second JSON value
}

func readJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	err := decode(w, r, value)
	return errors.Is(err, io.EOF)
}

func (s *Service) ttl(seconds int64) (time.Duration, bool) {
	if seconds <= 0 || seconds > math.MaxInt32 || seconds > int64(s.cfg.MaxTTL/time.Second) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// sandbox is the complete list schema required by the pinned Gitmoot client.
// ClientID, which the SDKs require, is set on e2b-profile sandboxes and, once
// an e2b template is registered, on every listed one; gitmoot-strict
// per-sandbox responses never change.
type sandbox struct {
	ID          string            `json:"sandboxID"`
	ClientID    string            `json:"clientID,omitempty"`
	TemplateID  string            `json:"templateID"`
	StartedAt   time.Time         `json:"startedAt"`
	EndAt       time.Time         `json:"endAt"`
	CPUCount    int               `json:"cpuCount"`
	MemoryMB    int               `json:"memoryMB"`
	DiskSizeMB  int               `json:"diskSizeMB"`
	State       string            `json:"state"`
	EnvdVersion string            `json:"envdVersion"`
	Metadata    map[string]string `json:"metadata"`
	Domain      string            `json:"domain"`
	// Set only by GET /sandboxes/{id} for an e2b sandbox whose driver
	// enforces egress policies, and for a gitmoot-strict one created
	// without internet (egress.go); never listed.
	AllowInternetAccess *bool              `json:"allowInternetAccess,omitempty"`
	Network             *egressNetworkInfo `json:"network,omitempty"`
}

func (s *Service) describe(row store.Row) sandbox {
	var metadata map[string]string
	_ = json.Unmarshal([]byte(row.Metadata), &metadata)
	cpus, memory := row.CPUs, row.MemoryMiB
	if cpus == 0 || memory == 0 { // recorded before rows carried their VM shape
		cpus, memory = s.cfg.CPUs, s.cfg.MemoryMiB
	}
	described := sandbox{ID: row.ID, TemplateID: row.TemplateID, StartedAt: row.Started, EndAt: row.Ends,
		CPUCount: cpus, MemoryMB: memory, DiskSizeMB: 10 * 1024,
		State: describedState(row.State), EnvdVersion: strictEnvdVersion, Metadata: metadata, Domain: s.cfg.Domain}
	if template, ok := s.registered(row); ok && template.Profile == ProfileE2B {
		described.EnvdVersion, described.ClientID = template.EnvdVersion, clientID
	}
	return described
}

// clientID is constant: E2B reports the serving node here, and sandboxd
// never discloses worker identity to clients.
const clientID = "sandboxd"

// registered returns the template a row was admitted under while it is still
// registered with the same profile.
func (s *Service) registered(row store.Row) (*entry, bool) {
	template, ok := s.templates.byID[row.TemplateID]
	if !ok || template.Profile != rowProfile(row.Profile) {
		return nil, false
	}
	return template, true
}

// servable reports whether row's enrolled worker still serves its template
// from the row's image, and the template is still registered with the row's
// profile. Callers hold s.mu.
func (s *Service) servable(row store.Row, m *member) bool {
	_, registered := s.registered(row)
	return registered && m != nil && m.serves[row.TemplateID] == row.Image
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// apiError writes the E2B API error shape {"code","message"}.
func apiError(w http.ResponseWriter, status int, message string) {
	jsonResponse(w, status, struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{status, message})
}

func unavailable(w http.ResponseWriter) {
	http.Error(w, "sandbox state unavailable", http.StatusServiceUnavailable)
}

func (s *Service) create(w http.ResponseWriter, r *http.Request) {
	var request createRequest
	if !readJSON(w, r, &request) || !request.Secure || request.AutoPause || len(request.EnvVars) != 0 {
		http.Error(w, "unsupported sandbox request", http.StatusBadRequest)
		return
	}
	template, known := s.templates.lookup(request.TemplateID)
	if !known || template.Profile != ProfileStrict {
		http.Error(w, "unsupported sandbox request", http.StatusBadRequest)
		return
	}
	egress, err := s.strictEgress(request.AllowInternetAccess)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ttl, ok := s.ttl(request.Timeout)
	if !ok {
		http.Error(w, "invalid sandbox timeout", http.StatusBadRequest)
		return
	}
	owner, ok := parseOwner(request.Metadata)
	if !ok {
		http.Error(w, "invalid sandbox owner metadata", http.StatusBadRequest)
		return
	}
	metadata, err := json.Marshal(request.Metadata)
	if err != nil {
		http.Error(w, "invalid metadata", http.StatusBadRequest)
		return
	}
	idBytes, err := randomHex(16)
	if err != nil {
		s.writeRefusal(w, ProfileStrict, stateUnavailable)
		return
	}
	token, err := randomHex(32)
	if err != nil {
		s.writeRefusal(w, ProfileStrict, stateUnavailable)
		return
	}
	hash := sha256.Sum256([]byte(token))
	started := time.Now().UTC()
	row := store.Row{ID: "sandboxd-" + idBytes, TokenHash: hash[:], Metadata: string(metadata), JobID: owner.job,
		TemplateID: template.ID, Profile: string(ProfileStrict), Attempt: owner.attempt, Generation: owner.generation,
		Fence: request.Metadata["daemon_fencing_token"], Started: started, Ends: started.Add(ttl)}
	if err := s.launch(r.Context(), &row, placement{egress: egress}); err != nil {
		s.writeRefusal(w, ProfileStrict, launchRefusal(err))
		return
	}
	response := struct {
		sandbox
		EnvdAccessToken string `json:"envdAccessToken"`
	}{sandbox: s.describe(row), EnvdAccessToken: token}
	jsonResponse(w, http.StatusCreated, response)
}

// owner is the Gitmoot job fence carried in sandbox metadata.
type owner struct {
	job                 string
	attempt, generation int64
}

func parseOwner(metadata map[string]string) (owner, bool) {
	job := strings.TrimSpace(metadata["job_id"])
	attempt, attemptErr := strconv.ParseInt(metadata["attempt"], 10, 64)
	generation, generationErr := strconv.ParseInt(metadata["lifecycle_generation"], 10, 64)
	if job == "" || len(job) > 256 || attemptErr != nil || attempt < 1 || generationErr != nil || generation < 0 {
		return owner{}, false
	}
	return owner{job: job, attempt: attempt, generation: generation}, true
}

// errLaunch is a failed or unproven VM start; its reservation stays held
// until reconciliation proves the VM absent.
var errLaunch = errors.New("sandbox VM start failed or unproven")

// launch schedules row onto a worker, starts its VM and marks it running.
// It returns a *refusal for a request no worker can take, or another error
// for an unavailable state (store.ErrLegacySlot included: a live pre-slot
// row blocks admission until reconciliation proves it gone). A local-only
// placement (a volume, an egress policy) runs on the local worker only.
func (s *Service) launch(ctx context.Context, row *store.Row, place placement) error {
	reconcileCtx, cancel := context.WithTimeout(ctx, workerTimeout)
	s.reconcileAll(reconcileCtx)
	cancel()
	s.mu.Lock()
	if s.draining {
		s.mu.Unlock()
		return errDraining
	}
	m, spec, err := s.admit(ctx, row, place)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.markBusy(row.ID)
	s.mu.Unlock()

	createCtx, cancel := context.WithTimeout(ctx, workerSlowTimeout)
	instance, err := m.api.CreateUntil(createCtx, spec, row.Ends)
	cancel()
	if errors.Is(err, worker.ErrStaleLease) {
		_ = s.offline(m, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearBusy(row.ID)
	// A worker that another gateway instance took over while this Create was
	// in flight answered outside this gateway's lease. Its answer cannot admit
	// the VM. A worker that merely blipped keeps this gateway's lease.
	fenced := m.superseded || m.lease != row.Lease
	if err != nil || fenced || instance.ID != row.ID || !instance.Running {
		var cause error
		switch {
		case err != nil:
			cause = err
		case fenced:
			cause = errors.New("worker lease superseded during create")
		default:
			cause = fmt.Errorf("worker answered VM %q running=%t", instance.ID, instance.Running)
		}
		// The cause can carry guest console output; it goes to this log only.
		log.Printf("sandbox %s: create on worker %s failed or unproven: %v", row.ID, m.id, cause)
		// A failed Create can have allocated a VM. Never release this reservation
		// until a complete inventory or a successful targeted destroy proves absence.
		_ = s.setState(context.Background(), row.ID, "unknown")
		// The driver alone knows every VM trace holding a volume; the client
		// learns why, while the row is held exactly as for any failed start.
		switch {
		case errors.Is(err, vm.ErrVolumeTransferBusy):
			return &refusal{status: http.StatusConflict, message: "volume storage operation in progress"}
		case errors.Is(err, vm.ErrVolumeInUse):
			return &refusal{status: http.StatusConflict, message: "volume is attached to another sandbox"}
		case errors.Is(err, vm.ErrVolumeNotFound):
			// Deleted between the name lookup and Create.
			return &refusal{status: http.StatusNotFound, message: "volume not found"}
		case errors.Is(err, vm.ErrVolumeMountPath):
			return &refusal{status: http.StatusBadRequest, message: "volume mount path not supported by this worker"}
		case errors.Is(err, vm.ErrImageTooOld):
			// The operator's image, not the request, is wrong; retrying
			// cannot help, so never the retryable 503.
			return &refusal{status: http.StatusInternalServerError, message: "template image does not support this sandbox's hardening or volume; the operator must rebuild it"}
		case errors.Is(err, vm.ErrMemoryPressure):
			// The worker's memory floor: retryable once guests go away.
			return &refusal{status: http.StatusServiceUnavailable, message: "worker host memory is below its floor; retry later", code: refusalMemoryFloor}
		}
		return errLaunch
	}
	if err := s.setState(context.Background(), row.ID, "running"); err != nil {
		return err
	}
	if rowProfile(row.Profile) == ProfileE2B {
		s.indexSigner(row.ID)
	}
	row.State = "running"
	return nil
}

// list serves one inventory view across profiles. A gitmoot-strict row keeps
// the completeness rule: if its online worker cannot describe it, the
// response it would belong to is a 503, never a short success. An e2b-profile
// row never makes a list fail; one that is not running or no longer servable
// is simply not listed.
func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	shared := s.templates.sharedProfile()
	query := r.URL.Query()
	limit := 100
	if values, ok := query["limit"]; ok {
		if len(values) != 1 {
			s.fail(w, shared, http.StatusBadRequest, "invalid page limit")
			return
		}
		parsed, err := strconv.Atoi(values[0])
		if err != nil || parsed < 1 || parsed > 100 {
			s.fail(w, shared, http.StatusBadRequest, "invalid page limit")
			return
		}
		limit = parsed
	}
	token := query.Get("nextToken")
	if _, ok := query["nextToken"]; ok && !validID(token) {
		s.fail(w, shared, http.StatusBadRequest, "invalid next token")
		return
	}
	filter, err := parseListFilter(query, s.templates)
	if err != nil {
		s.fail(w, shared, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), workerTimeout)
	s.reconcileAll(ctx)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	var offline []string
	for _, m := range s.workers {
		if !m.online {
			offline = append(offline, m.id)
		}
	}
	// With no worker observed there is no inventory at all, only guesses.
	if len(offline) == len(s.workers) {
		s.fail(w, shared, http.StatusServiceUnavailable, "sandbox state unavailable")
		return
	}
	rows, err := s.ledger.Active(r.Context())
	if err != nil {
		s.fail(w, shared, http.StatusServiceUnavailable, "sandbox state unavailable")
		return
	}
	// A worker that is no longer enrolled is reported like an offline one.
	offline = append(offline, s.unenrolled(rows)...)
	result := make([]sandbox, 0, len(rows))
	for _, row := range rows {
		// A pause or resume in flight keeps its row busy; the sandbox stays.
		transient := row.State == "pausing" || row.State == "resuming"
		if s.busy[row.ID] != nil && !transient || !filter.matches(row) {
			continue // Create or Destroy in flight: not yet, or no longer, a sandbox.
		}
		listable := row.State == "running" || row.State == "paused" || transient
		strict := rowProfile(row.Profile) == ProfileStrict
		m := s.byID[row.WorkerID]
		if m == nil || !m.online {
			// The worker's last known sandboxes stay listed: an offline or
			// removed worker neither strands nor silently drops them. The
			// header below says this part of the inventory is unconfirmed.
			if _, registered := s.registered(row); listable && (strict || registered) {
				result = append(result, s.describe(row))
			}
			continue
		}
		if !listable || !s.servable(row, m) {
			if strict {
				s.fail(w, shared, http.StatusServiceUnavailable, "sandbox state unavailable")
				return
			}
			continue
		}
		result = append(result, s.describe(row))
	}
	if s.templates.e2b {
		// SDK list parsing requires clientID on every item.
		for i := range result {
			result[i].ClientID = clientID
		}
	}
	before, byID := s.listOrder(filter.order)
	sort.Slice(result, func(i, j int) bool { return before(result[i], result[j]) })
	if len(offline) > 0 {
		w.Header().Set("X-Sandboxd-Offline-Workers", strings.Join(offline, ","))
	}
	running := 0
	for _, item := range result {
		if item.State == "running" {
			running++
		}
	}
	w.Header().Set("X-Total-Running", strconv.Itoa(running))
	start := 0
	if token != "" {
		cursor, err := s.cursor(r.Context(), token, byID, result)
		if err != nil {
			s.fail(w, shared, http.StatusBadRequest, "invalid next token")
			return
		}
		start = sort.Search(len(result), func(i int) bool { return before(cursor, result[i]) })
	}
	page := result[start:]
	if len(page) > limit {
		page = page[:limit]
		w.Header().Set("X-Next-Token", page[len(page)-1].ID)
	}
	jsonResponse(w, http.StatusOK, page)
}

// live reconciles the sandbox's own worker and returns its row only while it
// is running, current and owned under the worker's current lease. A paused
// sandbox, or one being paused or resumed, is errPaused.
func (s *Service) live(ctx context.Context, id string) (store.Row, *member, error) {
	row, m, err := s.present(ctx, id)
	if err == nil && row.State != "running" {
		return store.Row{}, nil, errPaused
	}
	return row, m, err
}

// errPaused refuses an action that needs a running sandbox (409).
var errPaused = errors.New("sandbox is paused")

// present is live that also returns a paused sandbox and one being paused or
// resumed (states "paused", "pausing" and "resuming").
func (s *Service) present(ctx context.Context, id string) (store.Row, *member, error) {
	s.mu.Lock()
	row, err := s.ledger.Get(ctx, id)
	m := s.byID[row.WorkerID]
	s.mu.Unlock()
	if err != nil {
		return store.Row{}, nil, err
	}
	if released(row) {
		return store.Row{}, nil, sql.ErrNoRows
	}
	if m == nil {
		return store.Row{}, nil, errors.New("sandbox worker is not enrolled")
	}
	if err := s.reconcile(ctx, m); err != nil {
		return store.Row{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if row, err = s.ledger.Get(ctx, id); err != nil {
		return store.Row{}, nil, err
	}
	if released(row) {
		return store.Row{}, nil, sql.ErrNoRows
	}
	// A pause or resume in flight keeps its row busy; only Create and
	// Destroy make a sandbox absent while they run.
	transient := row.State == "pausing" || row.State == "resuming"
	settled := (row.State == "running" || row.State == "paused") && s.busy[id] == nil
	if !transient && !settled || !s.servable(row, m) {
		return store.Row{}, nil, errors.New("sandbox not running")
	}
	if row, m, err = s.owned(ctx, id); err != nil {
		return store.Row{}, nil, err
	}
	return row, m, nil
}

// describedState is the E2B state of a row: "paused" from the moment a
// pause settles until a resume settles, "running" otherwise.
func describedState(state string) string {
	if state == "paused" || state == "resuming" {
		return "paused"
	}
	return "running"
}

// released reports a row that no longer holds a reservation: proven gone, or
// released by forget-worker without proof (its VM is then no longer managed).
func released(row store.Row) bool { return row.State == "gone" || row.State == "unverified" }

func statusFor(err error) int {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return http.StatusNotFound
	case errors.Is(err, errPaused):
		return http.StatusConflict
	}
	return http.StatusServiceUnavailable
}

func (s *Service) get(w http.ResponseWriter, r *http.Request, id string) {
	row, m, err := s.present(r.Context(), id)
	if err != nil {
		s.fail(w, s.profileOf(r.Context(), id), statusFor(err), "sandbox unavailable")
		return
	}
	described := s.describe(row)
	s.describeEgress(r.Context(), row, m, &described)
	jsonResponse(w, http.StatusOK, described)
}

func (s *Service) renew(w http.ResponseWriter, r *http.Request, id string) {
	var request timeoutRequest
	if !readJSON(w, r, &request) {
		s.fail(w, s.profileOf(r.Context(), id), http.StatusBadRequest, "invalid timeout")
		return
	}
	ttl, ok := s.ttl(request.Timeout)
	if !ok {
		s.fail(w, s.profileOf(r.Context(), id), http.StatusBadRequest, "invalid timeout")
		return
	}
	row, m, err := s.live(r.Context(), id)
	if err != nil {
		s.fail(w, s.profileOf(r.Context(), id), statusFor(err), "sandbox unavailable")
		return
	}
	if err := s.extend(r.Context(), id, m, time.Now().UTC().Add(ttl), false); err != nil {
		s.fail(w, rowProfile(row.Profile), http.StatusServiceUnavailable, "sandbox state unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// extend sets a live sandbox's end time. The worker enforces end times on its
// own; it must learn the new one before the ledger promises it. m.expiry keeps
// a concurrent reconciliation from re-sending the older end time; it is held
// only for this one bounded call, never across the worker's reconciliation.
//
// With onlyLater (connect), the end time only ever moves later: every end
// time update for m's sandboxes holds m.expiry, so the ledger's end time read
// under it is current, and neither the worker nor the ledger is sent an
// earlier one by a caller that read the row before a concurrent extension.
// Without it (set_timeout) the end time is set as asked, as on E2B.
func (s *Service) extend(ctx context.Context, id string, m *member, ends time.Time, onlyLater bool) error {
	callCtx, cancel := context.WithTimeout(ctx, workerTimeout)
	defer cancel()
	if err := m.expiry.lock(callCtx); err != nil {
		return err
	}
	defer m.expiry.unlock()
	if onlyLater {
		s.mu.Lock()
		row, err := s.ledger.Get(ctx, id)
		s.mu.Unlock()
		if err != nil {
			return err
		}
		if !ends.After(row.Ends) {
			return nil
		}
	}
	if err := m.api.Expire(callCtx, id, ends); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if onlyLater {
		return s.ledger.ExtendAtLeast(ctx, id, ends)
	}
	if err := s.ledger.Extend(ctx, id, ends); err != nil {
		return err
	}
	s.capTunnelLeases(id, ends)
	return nil
}

// delete confirms teardown through the sandbox's own worker. An offline
// worker leaves the reservation in place (503) until teardown is proven.
func (s *Service) delete(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	row, err := s.ledger.Get(r.Context(), id)
	m := s.byID[row.WorkerID]
	s.mu.Unlock()
	if err != nil {
		s.fail(w, s.templates.sharedProfile(), statusFor(err), "sandbox unavailable")
		return
	}
	profile := rowProfile(row.Profile)
	if released(row) {
		if profile == ProfileE2B {
			// E2B reports an already-killed sandbox as not found.
			s.fail(w, profile, http.StatusNotFound, "sandbox not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	unavailable := func(w http.ResponseWriter) {
		s.fail(w, profile, http.StatusServiceUnavailable, "sandbox state unavailable")
	}
	if m == nil {
		unavailable(w)
		return
	}
	if err := s.reconcile(r.Context(), m); err != nil {
		unavailable(w)
		return
	}
	// The busy mark set below, not the worker's reconciliation turn, keeps a
	// concurrent reconciliation from judging this row while Destroy runs. A
	// teardown already in flight (an Abort, a reconciliation, another delete)
	// is waited for, bounded, and decides: deleting stays idempotent.
	waitCtx, cancelWait := context.WithTimeout(r.Context(), workerSlowTimeout)
	defer cancelWait()
	s.mu.Lock()
	for {
		row, err = s.ledger.Get(r.Context(), id)
		if err != nil || released(row) {
			s.mu.Unlock()
			if err != nil {
				unavailable(w)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		settled := s.busy[id]
		if settled == nil {
			break
		}
		s.mu.Unlock()
		select {
		case <-settled:
		case <-waitCtx.Done():
			unavailable(w) // still in flight: the reservation stays held
			return
		}
		s.mu.Lock()
	}
	if err := s.setState(r.Context(), id, "unknown"); err != nil {
		s.mu.Unlock()
		unavailable(w)
		return
	}
	s.markBusy(id)
	s.mu.Unlock()
	destroyCtx, cancel := context.WithTimeout(r.Context(), workerSlowTimeout)
	destroyErr := m.api.Destroy(destroyCtx, id)
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearBusy(id)
	if destroyErr != nil {
		unavailable(w)
		return
	}
	if err := s.setState(r.Context(), id, "gone"); err != nil {
		unavailable(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) metrics(w http.ResponseWriter, r *http.Request, id string) {
	row, m, err := s.live(r.Context(), id)
	if err != nil {
		s.fail(w, s.profileOf(r.Context(), id), statusFor(err), "sandbox unavailable")
		return
	}
	if rowProfile(row.Profile) == ProfileE2B {
		s.metricsE2B(w, r, row, m)
		return
	}
	usageCtx, cancel := context.WithTimeout(r.Context(), workerTimeout)
	defer cancel()
	usage, err := m.api.Usage(usageCtx, id)
	if errors.Is(err, worker.ErrNoMetrics) {
		http.Error(w, "VM metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		unavailable(w)
		return
	}
	jsonResponse(w, http.StatusOK, []map[string]any{{
		"timestampUnix": time.Now().Unix(),
		"cpuCount":      s.describe(row).CPUCount,
		"cpuUsedPct":    usage.CPUUsedPct,
		"memUsed":       usage.MemoryUsedBytes,
		"memTotal":      usage.MemoryLimitBytes,
	}})
}
