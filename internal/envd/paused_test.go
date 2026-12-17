package envd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func expectPausedAnswer(t *testing.T, what string, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status || w.Header().Get("X-Sandboxd-Refusal") != code {
		t.Fatalf("%s: %d refusal=%q %s, want %d refusal=%q", what, w.Code, w.Header().Get("X-Sandboxd-Refusal"), w.Body, status, code)
	}
}

// TestPausedSandboxAnswers: for a paused sandbox the sandbox's own envd or
// traffic token gets 409 paused in the route's error shape (envd's health
// keeps 502, with the header), another token keeps its refusal, and
// nothing reaches the guest or wakes it.
func TestPausedSandboxAnswers(t *testing.T) {
	routes, fake, _ := newProxyFixture(t)
	fake.paused = true
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w
	}

	w := serve(envdRequest(http.MethodPost, "/process.Process/List", e2bID, e2bToken))
	expectPausedAnswer(t, "envd, own token", w, http.StatusConflict, "paused")
	if strings.TrimSpace(w.Body.String()) != `{"code":409,"message":"sandbox is paused"}` {
		t.Fatalf("envd paused body %s", w.Body)
	}
	expectPausedAnswer(t, "envd, other token", serve(envdRequest(http.MethodPost, "/process.Process/List", e2bID, "other")), http.StatusUnauthorized, "")
	expectPausedAnswer(t, "health, own token", serve(envdRequest(http.MethodGet, "/health", e2bID, e2bToken)), http.StatusBadGateway, "paused")
	expectPausedAnswer(t, "health, other token", serve(envdRequest(http.MethodGet, "/health", e2bID, "other")), http.StatusBadGateway, "")
	signed := serve(httptest.NewRequest(http.MethodGet, "http://gateway.test"+signedURL("a.txt", "read", "user", time.Now().Add(time.Minute).Unix()), nil))
	expectPausedAnswer(t, "signed URL", signed, http.StatusConflict, "paused")

	w = serve(portRequest("gateway.test", e2bID, exposedPort, trafficTokenHeader, e2bTrafficToken))
	expectPausedAnswer(t, "port, own traffic token", w, http.StatusConflict, "paused")
	if body := decodeGuestError(t, w); body.Message != "sandbox is paused" || body.Port != exposedPort || body.SandboxID != e2bID {
		t.Fatalf("port paused body %+v", body)
	}
	expectPausedAnswer(t, "port, own envd token", serve(portRequest("gateway.test", e2bID, exposedPort, "X-Access-Token", e2bToken)), http.StatusConflict, "paused")
	expectPausedAnswer(t, "port, other token", serve(portRequest("gateway.test", e2bID, exposedPort, trafficTokenHeader, e2bToken)), http.StatusForbidden, "")
	expectPausedAnswer(t, "unexposed port", serve(portRequest("gateway.test", e2bID, 8080, trafficTokenHeader, e2bTrafficToken)), http.StatusForbidden, "")
	if fake.dials != 0 || fake.wakes != 0 {
		t.Fatalf("a paused sandbox was dialed %d times, woken %d times", fake.dials, fake.wakes)
	}
}

// TestAutoResumeWakeOnTheProxy: for a sandbox created with autoResume an
// envd request, a guest port request and a signed URL wake it and are
// served; health checks and unexposed ports never wake it; a refused wake
// passes on its code and Retry-After.
func TestAutoResumeWakeOnTheProxy(t *testing.T) {
	routes, fake, seen := newProxyFixture(t)
	fake.autoResume = true
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w
	}
	fake.paused = true
	expectPausedAnswer(t, "health", serve(envdRequest(http.MethodGet, "/health", e2bID, e2bToken)), http.StatusBadGateway, "paused")
	expectPausedAnswer(t, "unexposed port", serve(portRequest("gateway.test", e2bID, 8080, trafficTokenHeader, e2bTrafficToken)), http.StatusForbidden, "")
	if fake.wakes != 0 {
		t.Fatalf("health or an unexposed port woke the sandbox %d times", fake.wakes)
	}
	for _, c := range []struct {
		what string
		r    *http.Request
	}{
		{"envd", envdRequest(http.MethodPost, "/process.Process/List", e2bID, e2bToken)},
		{"port", portRequest("gateway.test", e2bID, exposedPort, trafficTokenHeader, e2bTrafficToken)},
		{"signed URL", httptest.NewRequest(http.MethodGet, "http://gateway.test"+signedURL("a.txt", "read", "user", time.Now().Add(time.Minute).Unix()), nil)},
	} {
		fake.paused = true
		wakes := fake.wakes
		if w := serve(c.r); w.Code != http.StatusOK || fake.wakes != wakes+1 {
			t.Fatalf("%s on a paused autoResume sandbox: %d %s after %d wakes", c.what, w.Code, w.Body, fake.wakes-wakes)
		}
		<-seen
	}

	fake.paused = true
	fake.refusal = &Refusal{Status: http.StatusServiceUnavailable, Code: "draining", Message: "draining", RetryAfter: "30"}
	for _, r := range []*http.Request{
		envdRequest(http.MethodPost, "/process.Process/List", e2bID, e2bToken),
		portRequest("gateway.test", e2bID, exposedPort, trafficTokenHeader, e2bTrafficToken),
	} {
		w := serve(r)
		expectPausedAnswer(t, "refused wake", w, http.StatusServiceUnavailable, "draining")
		if w.Header().Get("Retry-After") != "30" {
			t.Fatalf("refused wake Retry-After = %q", w.Header().Get("Retry-After"))
		}
	}
}
