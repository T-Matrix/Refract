package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublicFrontendTakesPriorityOverDefaultUpstream(t *testing.T) {
	var upstreamRequests atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		upstreamRequests.Add(1)
		_, _ = writer.Write([]byte("upstream root"))
	}))
	defer upstream.Close()

	gateway, server := newTestGateway(t, upstream.URL)
	defer gateway.Close()
	defer server.Close()

	response, err := http.Get(server.URL + "/?source=test")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), "Refract · 通用反向代理") {
		t.Fatalf("frontend status=%d body=%q", response.StatusCode, body)
	}
	if upstreamRequests.Load() != 0 {
		t.Fatalf("root request reached default upstream %d times", upstreamRequests.Load())
	}
	if response.Header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(response.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		response.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("frontend security headers = %#v", response.Header)
	}
}

func TestPublicFrontendTakesPriorityOverAdminRootRedirect(t *testing.T) {
	gateway := newAdminTestGateway(t)
	response := adminRequest(t, gateway, http.MethodGet, "/", nil, nil, false)
	if response.Code != http.StatusOK || response.Header().Get("Location") != "" || !strings.Contains(response.Body.String(), "Refract") {
		t.Fatalf("admin root status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}

func TestPublicFrontendAssetsAreCachedAndSupportHead(t *testing.T) {
	gateway := New(testConfig())
	defer gateway.Close()

	getRequest := httptest.NewRequest(http.MethodGet, "https://proxy.test"+publicAssetPrefix+"frontend.css", nil)
	getResponse := httptest.NewRecorder()
	gateway.ServeHTTP(getResponse, getRequest)
	if getResponse.Code != http.StatusOK || !strings.HasPrefix(getResponse.Header().Get("Content-Type"), "text/css") ||
		!strings.Contains(getResponse.Header().Get("Cache-Control"), "immutable") || getResponse.Body.Len() == 0 {
		t.Fatalf("asset status=%d headers=%#v bytes=%d", getResponse.Code, getResponse.Header(), getResponse.Body.Len())
	}

	headRequest := httptest.NewRequest(http.MethodHead, "https://proxy.test/", nil)
	headResponse := httptest.NewRecorder()
	gateway.ServeHTTP(headResponse, headRequest)
	contentLength, err := strconv.Atoi(headResponse.Header().Get("Content-Length"))
	if err != nil || headResponse.Code != http.StatusOK || contentLength <= 0 || headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD status=%d length=%q body=%d", headResponse.Code, headResponse.Header().Get("Content-Length"), headResponse.Body.Len())
	}
}

func TestPublicAvatarUsesEmbeddedDefaultWithoutAdmin(t *testing.T) {
	gateway := New(testConfig())
	defer gateway.Close()
	request := httptest.NewRequest(http.MethodHead, "https://proxy.test/_gateway/avatar", nil)
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "image/png" ||
		response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Length") == "" || response.Body.Len() != 0 {
		t.Fatalf("default avatar status=%d headers=%#v body=%d", response.Code, response.Header(), response.Body.Len())
	}
}

func TestPublicFrontendAssetRejectsWrites(t *testing.T) {
	gateway := New(testConfig())
	defer gateway.Close()
	request := httptest.NewRequest(http.MethodPost, "https://proxy.test"+publicAssetPrefix+"frontend.js", strings.NewReader("ignored"))
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("asset write status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func TestHealthPublishesConfiguredFrontendEntry(t *testing.T) {
	cfg := testConfig()
	cfg.PublicBaseURL = mustURL(t, "https://proxy.configured.example")
	gateway := New(cfg)
	defer gateway.Close()
	request := httptest.NewRequest(http.MethodGet, "https://internal.example/_gateway/health", nil)
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	var payload map[string]any
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || payload["public_base_url"] != "https://proxy.configured.example" {
		t.Fatalf("health status=%d payload=%#v", response.Code, payload)
	}
}

func TestDomainTrafficCounterWindowAndActive(t *testing.T) {
	t.Parallel()

	c := newDomainTrafficCounter()
	c.AddActive(2)
	c.AddUpload(128)
	c.AddDownload(4096)

	snap := c.Snapshot()
	if snap.ActiveRequests != 2 || snap.UploadTotal != 128 || snap.DownloadTotal != 4096 || snap.UploadBPS != 128 || snap.DownloadBPS != 4096 {
		t.Fatalf("unexpected current-second snapshot: %+v", snap)
	}

	nowSec := c.monotonicSec()
	c.mu.Lock()
	c.curSec = nowSec - 1
	c.curUp = 256
	c.curDown = 8192
	c.prevSec = nowSec - 2
	c.prevUp = 999
	c.prevDown = 999
	c.mu.Unlock()

	snapPrev := c.Snapshot()
	if snapPrev.UploadBPS != 256 || snapPrev.DownloadBPS != 8192 {
		t.Fatalf("expected previous-second hold rate (256, 8192), got (%d, %d)", snapPrev.UploadBPS, snapPrev.DownloadBPS)
	}

	c.mu.Lock()
	c.curSec = nowSec - 5
	c.mu.Unlock()
	c.AddActive(-2)

	snapIdle := c.Snapshot()
	if snapIdle.ActiveRequests != 0 || snapIdle.UploadBPS != 0 || snapIdle.DownloadBPS != 0 || snapIdle.DownloadTotal != 4096 {
		t.Fatalf("expected zeroed stale rate and preserved totals, got %+v", snapIdle)
	}
}

func TestHealthLiveMetricsIsolatedPerAgentDomainAndHiddenOnController(t *testing.T) {
	t.Parallel()

	payload := strings.Repeat("emby-stream-bytes-", 64)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer upstream.Close()

	cfg := testConfig()
	cfg.AllowPrivateTargets = true
	cfg.AllowUnsigned = true
	agentGw, err := NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked agent: %v", err)
	}
	agentGw.cfg.Role = RoleAgent
	defer agentGw.Close()

	baseRT := runtimeSettingsFromConfig(cfg)
	agentGw.applyAssignedDomains([]agentDomainConfig{
		{ID: "dom_a", Domain: "a.example.test"},
		{ID: "dom_b", Domain: "b.example.test"},
	}, baseRT, cfg)

	proxyReq := httptest.NewRequest(http.MethodGet, "https://a.example.test/"+upstream.URL+"/library", nil)
	proxyRec := httptest.NewRecorder()
	agentGw.ServeHTTP(proxyRec, proxyReq)
	if proxyRec.Code != http.StatusOK || proxyRec.Body.Len() != len(payload) {
		t.Fatalf("proxy status=%d len=%d want=%d", proxyRec.Code, proxyRec.Body.Len(), len(payload))
	}

	// Verify hot-reload preserves existing per-domain Stats counters.
	agentGw.applyAssignedDomains([]agentDomainConfig{
		{ID: "dom_a", Domain: "a.example.test"},
		{ID: "dom_b", Domain: "b.example.test"},
	}, baseRT, cfg)

	healthARec := httptest.NewRecorder()
	agentGw.ServeHTTP(healthARec, httptest.NewRequest(http.MethodGet, "https://a.example.test/_gateway/health", nil))
	var healthA struct {
		OK   bool `json:"ok"`
		Live *struct {
			Domain         string `json:"domain"`
			DownloadTotal  int64  `json:"download_total"`
			UploadTotal    int64  `json:"upload_total"`
			ActiveRequests int64  `json:"active_requests"`
			WatchingCount  int    `json:"watching_count"`
		} `json:"live"`
	}
	if err := json.NewDecoder(healthARec.Body).Decode(&healthA); err != nil {
		t.Fatal(err)
	}
	if !healthA.OK || healthA.Live == nil || healthA.Live.Domain != "a.example.test" || healthA.Live.DownloadTotal < int64(len(payload)) {
		t.Fatalf("unexpected domain A live health: %+v (live=%+v)", healthA, healthA.Live)
	}

	healthBRec := httptest.NewRecorder()
	agentGw.ServeHTTP(healthBRec, httptest.NewRequest(http.MethodGet, "https://b.example.test/_gateway/health", nil))
	var healthB struct {
		Live *struct {
			Domain        string `json:"domain"`
			DownloadTotal int64  `json:"download_total"`
		} `json:"live"`
	}
	if err := json.NewDecoder(healthBRec.Body).Decode(&healthB); err != nil {
		t.Fatal(err)
	}
	if healthB.Live == nil || healthB.Live.Domain != "b.example.test" || healthB.Live.DownloadTotal != 0 {
		t.Fatalf("expected isolated domain B download_total=0, got %+v", healthB.Live)
	}

	headPingRec := httptest.NewRecorder()
	agentGw.ServeHTTP(headPingRec, httptest.NewRequest(http.MethodHead, "https://a.example.test/_gateway/health?ping=1", nil))
	if headPingRec.Code != http.StatusOK || headPingRec.Body.Len() != 0 {
		t.Fatalf("HEAD ping status=%d bodyLen=%d", headPingRec.Code, headPingRec.Body.Len())
	}

	ctrlCfg := testConfig()
	ctrlCfg.Role = RoleController
	ctrlGw, err := NewChecked(ctrlCfg)
	if err != nil {
		t.Fatalf("NewChecked controller: %v", err)
	}
	defer ctrlGw.Close()
	ctrlHealthRec := httptest.NewRecorder()
	ctrlGw.ServeHTTP(ctrlHealthRec, httptest.NewRequest(http.MethodGet, "https://ctrl.example.test/_gateway/health", nil))
	var ctrlHealth map[string]any
	if err := json.NewDecoder(ctrlHealthRec.Body).Decode(&ctrlHealth); err != nil {
		t.Fatal(err)
	}
	if _, hasLive := ctrlHealth["live"]; hasLive {
		t.Fatalf("controller health must not expose live field, got %+v", ctrlHealth)
	}
}

func TestPublicFrontendIncludesDomainLiveCard(t *testing.T) {
	t.Parallel()

	gateway := New(testConfig())
	defer gateway.Close()

	rec := httptest.NewRecorder()
	gateway.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://proxy.test/", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `id="domain-live-card" aria-label="当前反代域名实时状态">`) || !strings.Contains(body, `id="domain-live-total"`) || !strings.Contains(body, `>实时状态<`) || !strings.Contains(body, `frontend.js?v=2.4.4`) {
		t.Fatalf("expected non-hidden domain-live-card and frontend.js?v=2.4.4 in homepage HTML")
	}
}
