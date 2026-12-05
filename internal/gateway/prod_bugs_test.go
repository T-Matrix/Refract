package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestControllerBeginShutdownUnblocksSSE(t *testing.T) {
	t.Parallel()

	ctrl := newControllerTestGateway(t)
	ctx := context.Background()
	node, enrollTok, err := ctrl.telemetry.CreateEdgeNode(ctx, edgeNodeRecord{
		Name:   "Edge Shutdown Test",
		Region: "DE",
	})
	if err != nil {
		t.Fatalf("CreateEdgeNode: %v", err)
	}
	_, secret, err := ctrl.telemetry.CompleteEdgeNodeEnrollment(ctx, enrollTok, "2.0.0-test", "linux/amd64", "edge-test")
	if err != nil {
		t.Fatalf("CompleteEdgeNodeEnrollment: %v", err)
	}
	_ = node

	srv := httptest.NewUnstartedServer(ctrl)
	srv.Start()
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/_agent/api/v1/events", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status=%d, want 200", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, `"config_changed"`) {
		t.Fatalf("expected initial config_changed SSE event, got line=%q err=%v", line, err)
	}

	// BeginShutdown closes SSE streams immediately so Shutdown finishes well under 1s instead of hanging.
	ctrl.BeginShutdown()

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Config.Shutdown(shutCtx); err != nil {
		t.Fatalf("http.Server.Shutdown failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Shutdown took too long with active SSE: %s", elapsed)
	}

	// Subsequent subscribe attempts after BeginShutdown must receive 503 immediately.
	rec := httptest.NewRecorder()
	sseReq := httptest.NewRequest(http.MethodGet, "https://ctrl.example.test/_agent/api/v1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+secret)
	ctrl.ServeHTTP(rec, sseReq)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-shutdown SSE status=%d, want 503", rec.Code)
	}
}

func TestAgentConfigSyncForwardCompatibleDigest(t *testing.T) {
	t.Parallel()

	const wantBundleSHA = "future-bundle-sha256-etag-001"
	var serveCorrupt atomic.Bool
	var omitWireHeader atomic.Bool
	var notModifiedCount atomic.Int32

	fakeCtrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_agent/api/v1/config":
			if inm := strings.Trim(strings.TrimSpace(r.Header.Get("If-None-Match")), `"`); inm != "" && inm == wantBundleSHA && !serveCorrupt.Load() {
				notModifiedCount.Add(1)
				w.Header().Set("ETag", `"`+wantBundleSHA+`"`)
				w.WriteHeader(http.StatusNotModified)
				return
			}
			// Simulate a newer Controller adding an unknown field ("future_v3_flag") whose
			// SHA256 differs from computeAgentConfigSHA256(olderAgentStruct).
			rawMap := map[string]any{
				"node_id":                "nd_fwd_1",
				"node_name":              "Forward Edge",
				"public_base_url":        "https://edge.example.test",
				"public_portal_enabled":  true,
				"signing_secret_hex":     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				"signed_url_ttl_seconds": 3600,
				"runtime": func() runtimeSettings {
					rt := runtimeSettingsFromConfig(testConfig())
					rt.AllowUnsigned = true
					rt.DisableCache = true
					rt.MaxConcurrentRequests = 128
					rt.MaxConcurrentPerIP = 32
					return rt
				}(),
				"policy": map[string]any{
					"mode": "blacklist",
				},
				"future_v3_flag": true,
				"revision":       7,
				"sha256":         wantBundleSHA,
				"generated_at":   1700000000,
			}
			raw, _ := json.Marshal(rawMap)
			sum := sha256.Sum256(raw)
			wireHex := hex.EncodeToString(sum[:])
			if serveCorrupt.Load() {
				wireHex = strings.Repeat("0", 64)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"`+wantBundleSHA+`"`)
			if !omitWireHeader.Load() {
				w.Header().Set("X-Refract-Config-SHA256", wireHex)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(raw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fakeCtrl.Close()

	cfg := testConfig()
	cfg.Role = RoleStandalone
	gw, err := NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked: %v", err)
	}
	defer gw.Close()

	ac := &agentClient{
		gateway:       gw,
		statePath:     filepath.Join(t.TempDir(), "state.json"),
		controllerURL: fakeCtrl.URL,
		agentSecret:   "sec-test",
		httpClient:    fakeCtrl.Client(),
	}

	ctx := context.Background()
	// 1. Corrupted wire digest must be rejected.
	serveCorrupt.Store(true)
	if err := ac.syncConfig(ctx); err == nil || !strings.Contains(err.Error(), "wire digest mismatch") {
		t.Fatalf("expected wire digest mismatch error, got: %v", err)
	}

	// 2. Legacy controller (no wire header) with mismatched struct SHA256 must still be rejected.
	serveCorrupt.Store(false)
	omitWireHeader.Store(true)
	if err := ac.syncConfig(ctx); err == nil || !strings.Contains(err.Error(), "config bundle digest mismatch") {
		t.Fatalf("expected struct digest mismatch error without wire header, got: %v", err)
	}

	// 3. Valid X-Refract-Config-SHA256 accepts future fields, preserves ETag, and second sync gets 304.
	omitWireHeader.Store(false)
	if err := ac.syncConfig(ctx); err != nil {
		t.Fatalf("expected forward-compatible syncConfig to succeed, got: %v", err)
	}
	ac.mu.RLock()
	gotSHA := ac.appliedSHA256
	gotRev := ac.appliedRevision
	ac.mu.RUnlock()
	if gotSHA != wantBundleSHA || gotRev != 7 {
		t.Fatalf("unexpected applied state: sha=%q rev=%d", gotSHA, gotRev)
	}
	if !gw.liveRuntime().AllowUnsigned {
		t.Fatalf("expected AllowUnsigned=true from synced bundle")
	}
	if err := ac.syncConfig(ctx); err != nil {
		t.Fatalf("second syncConfig failed: %v", err)
	}
	if notModifiedCount.Load() != 1 {
		t.Fatalf("expected 304 Not Modified on second sync using preserved ETag, got %d", notModifiedCount.Load())
	}
}

func TestPlaybackCGNATMultiIPSessionUnifiedAndKick(t *testing.T) {
	t.Parallel()

	tr := newPlaybackTracker()
	host := "emby.example.test:443"

	// Inject cached metadata for item 827818 so formatPlaybackFlowDisplay resolves cleanly.
	tr.ObserveJSONResponse(playbackRequestMeta{
		ClientIP:     "198.51.100.102",
		DeviceID:     "dev-cgnat-1",
		DeviceName:   "iPhone",
		ClientName:   "CapyPlayer",
		UpstreamHost: host,
		Path:         "/emby/Users/u1/Items/827818",
	}, map[string]any{
		"Id":                "827818",
		"Name":              "第138集",
		"Type":              "Episode",
		"SeriesName":        "斗破苍穹",
		"ParentIndexNumber": json.Number("5"),
		"IndexNumber":       json.Number("138"),
		"RunTimeTicks":      json.Number("12000000000"), // 1200s
	})

	// 1. Video stream starts from cellular egress IP .102
	conns := newConnectionTracker()
	defer conns.Close()
	_, flowCancel := context.WithCancel(context.Background())
	defer flowCancel()
	flow := conns.StartForIdentity(flowCancel, "198.51.100.102", http.MethodGet, host, host, "/emby/Videos/827818/stream", "stream", "CapyPlayer/1.0", "dev-cgnat-1", "CapyPlayer")
	flow.AddDownload(104857600) // 100 MiB

	_, _, blocked := tr.ObserveStreamStart(playbackRequestMeta{
		ClientIP:     "198.51.100.102",
		DeviceID:     "dev-cgnat-1",
		DeviceName:   "iPhone",
		ClientName:   "CapyPlayer",
		UpstreamHost: host,
		Path:         "/emby/Videos/827818/stream",
		Flow:         flow,
	})
	if blocked {
		t.Fatalf("initial stream start unexpectedly blocked")
	}

	// 2. Playing/Progress arrives 5s later from different CGNAT egress IP .230 on same DeviceID
	tr.ObservePlayingReport(playbackRequestMeta{
		ClientIP:     "198.51.100.230",
		DeviceID:     "dev-cgnat-1",
		DeviceName:   "iPhone",
		ClientName:   "CapyPlayer",
		UpstreamHost: host,
		Path:         "/emby/Sessions/Playing/Progress",
	}, []byte(`{"ItemId":"827818","PositionTicks":8640000000,"IsPaused":false,"PlayMethod":"DirectStream"}`))

	snap := tr.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 unified playback session across CGNAT IPs, got %d: %+v", len(snap), snap)
	}
	if snap[0].BytesOut != 104857600 || snap[0].ProgressPct != 72 || snap[0].PlayMethod != "DirectStream" {
		t.Fatalf("unexpected unified session stats: bytes=%d pct=%d method=%q", snap[0].BytesOut, snap[0].ProgressPct, snap[0].PlayMethod)
	}
	if !strings.HasPrefix(snap[0].SessionKey, "dev|dev-cgnat-1|") {
		t.Fatalf("expected device-scoped session key, got %q", snap[0].SessionKey)
	}

	// 3. Different device on another IP gets its own separate session; anonymous (no DeviceID) stays IP-scoped.
	tr.ObservePlayingReport(playbackRequestMeta{
		ClientIP:     "198.51.100.230",
		DeviceID:     "dev-other-2",
		ClientName:   "Infuse",
		UpstreamHost: host,
		Path:         "/emby/Sessions/Playing/Progress",
	}, []byte(`{"ItemId":"827818","PositionTicks":1200000000,"PlayMethod":"DirectPlay"}`))
	if got := len(tr.Snapshot()); got != 2 {
		t.Fatalf("expected 2 sessions when different DeviceID joins, got %d", got)
	}

	// 4. Terminating dev-cgnat-1 blocks its reconnect even from a 3rd CGNAT IP (.244),
	// without affecting dev-other-2 or anonymous users on other IPs.
	canceled, _, _, _ := tr.TerminateSession(snap[0].SessionKey, 30*time.Second)
	if canceled != 1 {
		t.Fatalf("expected 1 canceled flow, got %d", canceled)
	}
	_, _, blockedThirdIP := tr.ObserveStreamStart(playbackRequestMeta{
		ClientIP:     "198.51.100.244",
		DeviceID:     "dev-cgnat-1",
		ClientName:   "CapyPlayer",
		UpstreamHost: host,
		Path:         "/emby/Videos/827818/stream",
	})
	if !blockedThirdIP {
		t.Fatalf("expected kicked device to remain blocked across 3rd CGNAT IP")
	}
	_, _, blockedOther := tr.ObserveStreamStart(playbackRequestMeta{
		ClientIP:     "198.51.100.244",
		DeviceID:     "dev-other-2",
		ClientName:   "Infuse",
		UpstreamHost: host,
		Path:         "/emby/Videos/827818/stream",
	})
	if blockedOther {
		t.Fatalf("other device must not be blocked by dev-cgnat-1 kick")
	}
}

func TestCloudflareCNAMETransientTimeoutPreservesSyncedState(t *testing.T) {
	t.Parallel()

	var cfMu sync.Mutex
	var timeoutCNAMEList atomic.Bool
	var cnameListCalls atomic.Int32
	var aDeleteCalls atomic.Int32

	cfServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cfMu.Lock()
		defer cfMu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []cfZone{{ID: "z_cf", Name: "example.test", Status: "active"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/zones/z_cf/dns_records":
			recType := r.URL.Query().Get("type")
			if recType == "CNAME" {
				cnameListCalls.Add(1)
				if timeoutCNAMEList.Load() {
					// Return gateway timeout / transient CF error to trigger isTransientCloudflareError fast.
					w.WriteHeader(http.StatusGatewayTimeout)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"success": false,
						"errors":  []map[string]any{{"code": 504, "message": "upstream request timeout"}},
					})
					return
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result":  []cfDNSRecord{{ID: "rec-cname-1", Type: "CNAME", Name: "emby.example.test", Content: "sched.alidns.test", TTL: 60, Proxied: false}},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/dns_records/"):
			aDeleteCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]string{"id": "x"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cfServer.Close()

	// Mock minimal AxisNow API server for syncDomainSmartDNS
	anServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/system_dns_providers" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "result": []map[string]any{{
					"uuid": "sys-ali-1", "name": "阿里云", "type": "alibaba-cloud", "source": "platform",
					"zones": []map[string]any{{"uuid": "zone-ali-1", "name": "alidns.test", "zone": "alidns.test"}},
				}},
			})
		case r.URL.Path == "/dns_providers" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
		case r.Method == http.MethodGet && r.URL.Path == "/dns_routing_domains/an-dom-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": axisnowRemoteRoutingDomain{
					UUID: "an-dom-1", Name: "emby", Domain: "sched.alidns.test",
					DNSProviderID: "sys-ali-1", RecordType: "A", ProviderSource: "platform", Status: "active",
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/dns_routing_rules/filter":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": []axisnowRemoteRuleEntity{{
					UUID: "rule-1", Domain: "sched.alidns.test", Type: "A", GeoISP: "default",
					Description: "Managed by Refract", DNSDomainUUID: "an-dom-1", Status: "active",
					Action: axisnowRemoteRuleAction{
						Method: "ip_election",
						Conf: axisnowRemoteRuleConf{
							AddressPool:      axisnowRemoteAddressPool{Mode: "customize", Groups: []axisnowRemoteAddressGroup{{Type: "ip", IPs: []string{"203.0.113.10"}}}},
							ResponseStrategy: axisnowRemoteResponseStrategy{ElectionStrategy: "priority_order", IPQuantity: 1},
							TTLConf:          buildAxisNowTTLConf("alibaba-cloud", "free"),
						},
					},
				}},
			})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/dns_routing_rules/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"result": axisnowRemoteRuleEntity{
					UUID: "rule-1", Domain: "sched.alidns.test", Type: "A", GeoISP: "default",
					Description: "Managed by Refract", DNSDomainUUID: "an-dom-1", Status: "active",
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{}})
		}
	}))
	defer anServer.Close()

	gw := newControllerTestGateway(t)
	gw.axisnow.apiBase = anServer.URL
	gw.cloudflare.apiBase = cfServer.URL
	ctx := context.Background()

	encAN, _ := gw.axisnow.cipher.Encrypt("an-tok")
	_ = gw.telemetry.SaveAxisNowDNS(ctx, axisnowDNSStored{
		axisnowDNSSettings: axisnowDNSSettings{
			Enabled: true, APIBase: anServer.URL,
			DefaultProviderUUID: "sys-ali-1", DefaultProviderSource: "platform",
			DefaultProviderType: "alibaba-cloud", DefaultZoneUUID: "zone-ali-1",
			DefaultZoneName: "alidns.test", DefaultZonePlan: "free",
		},
		EncryptedToken: encAN,
	})
	encCF, _ := gw.cloudflare.cipher.Encrypt("cf-tok")
	_ = gw.telemetry.SaveCloudflareDNS(ctx, cloudflareDNSStored{
		cloudflareDNSSettings: cloudflareDNSSettings{Enabled: true, ZoneID: "z_cf", RootDomain: "example.test", TTL: 60},
		EncryptedToken:        encCF,
	})

	now := time.Now()
	node, enr, _ := gw.telemetry.CreateEdgeNode(ctx, edgeNodeRecord{Name: "Edge1", Region: "DE", ManualIPv4: "203.0.113.10"})
	node, _, _ = gw.telemetry.CompleteEdgeNodeEnrollment(ctx, enr, "1.0", "linux/amd64", "e1")
	_ = gw.telemetry.RecordEdgeNodeHeartbeat(ctx, node.ID, 1, "s", "1.0", "linux/amd64", "e1", "", "", "", now.Unix())

	dom, err := gw.telemetry.CreateEdgeDomain(ctx, edgeDomainRecord{
		Domain:  "emby.example.test",
		Name:    "Emby",
		Enabled: true,
		NodeIDs: []string{node.ID},
		DNSMode: domainDNSAxisNowSmart,
		SmartDNS: &edgeDomainSmartDNS{
			RoutingDomainUUID: "an-dom-1",
			RoutingDomainHost: "sched.alidns.test",
			ProviderUUID:      "sys-ali-1",
			ProviderType:      "alibaba-cloud",
			ZonePlan:          "free",
			AutoCFCNAME:       true,
			CFCNAMESynced:     true,
			CFCNAMEStatus:     "synced",
			Lines: []smartDNSLineRule{{
				GeoISP: "default", Label: "默认", NodeIDs: []string{node.ID},
				AxisNowRuleUUID: "rule-1", ElectionStrategy: "priority_order", IPQuantity: 1, Enabled: true,
			}},
		},
	})
	if err != nil {
		t.Fatalf("CreateEdgeDomain: %v", err)
	}

	// 1. SyncEdgeDomainCNAME fails fast if CNAME lookup errors, never deleting A/AAAA records.
	timeoutCNAMEList.Store(true)
	if err := gw.cloudflare.SyncEdgeDomainCNAME(ctx, dom.ID, dom.Domain, "sched.alidns.test"); err == nil {
		t.Fatalf("expected SyncEdgeDomainCNAME error on CNAME list failure")
	}
	if aDeleteCalls.Load() != 0 {
		t.Fatalf("expected 0 A/AAAA delete calls when CNAME lookup fails, got %d", aDeleteCalls.Load())
	}

	// 2. Transient Cloudflare error on already-synced domain keeps CFCNAMESynced=true & status=synced.
	if err := gw.axisnow.SyncEdgeDomainSmartDNS(ctx, dom, now); err != nil {
		t.Fatalf("expected transient verify error on already-synced CNAME not to fail sync, got: %v", err)
	}
	gotDom, err := gw.telemetry.GetEdgeDomain(ctx, dom.ID)
	if err != nil {
		t.Fatalf("GetEdgeDomain: %v", err)
	}
	if !gotDom.SmartDNS.CFCNAMESynced || gotDom.SmartDNS.CFCNAMEStatus != "synced" {
		t.Fatalf("expected CFCNAMESynced=true & status=synced preserved, got synced=%v status=%q", gotDom.SmartDNS.CFCNAMESynced, gotDom.SmartDNS.CFCNAMEStatus)
	}

	// 3. Reconcile (!force) within 1 hour skips redundant Cloudflare CNAME check altogether.
	callsBeforeSkip := cnameListCalls.Load()
	later := now.Add(5 * time.Minute)
	_ = gw.telemetry.RecordEdgeNodeHeartbeat(ctx, node.ID, 1, "s", "1.0", "linux/amd64", "e1", "", "", "", later.Unix())
	if err := gw.axisnow.syncEdgeDomainSmartDNS(ctx, gotDom, later, false); err != nil {
		t.Fatalf("non-forced reconcile within 1h failed: %v", err)
	}
	if cnameListCalls.Load() != callsBeforeSkip {
		t.Fatalf("expected non-forced reconcile within 1h to skip CF CNAME check (before=%d after=%d)", callsBeforeSkip, cnameListCalls.Load())
	}

	// 4. Unsynced domain hitting Cloudflare error marks CFCNAMEStatus="error" and returns an error.
	domUnsynced, err := gw.telemetry.CreateEdgeDomain(ctx, edgeDomainRecord{
		Domain:  "emby-new.example.test",
		Name:    "Emby New",
		Enabled: true,
		NodeIDs: []string{node.ID},
		DNSMode: domainDNSAxisNowSmart,
		SmartDNS: &edgeDomainSmartDNS{
			RoutingDomainUUID: "an-dom-1",
			RoutingDomainHost: "sched.alidns.test",
			ProviderUUID:      "sys-ali-1",
			ProviderType:      "alibaba-cloud",
			ZonePlan:          "free",
			AutoCFCNAME:       true,
			CFCNAMESynced:     false,
			CFCNAMEStatus:     "pending",
			Lines: []smartDNSLineRule{{
				GeoISP: "default", Label: "默认", NodeIDs: []string{node.ID},
				AxisNowRuleUUID: "rule-1", ElectionStrategy: "priority_order", IPQuantity: 1, Enabled: true,
			}},
		},
	})
	if err != nil {
		t.Fatalf("CreateEdgeDomain unsynced: %v", err)
	}
	gw.axisnow.cnameReadyProbe = func(context.Context, string) (bool, []string, string) {
		return true, []string{"203.0.113.10"}, "ready"
	}
	if err := gw.axisnow.SyncEdgeDomainSmartDNS(ctx, domUnsynced, later); err == nil {
		t.Fatalf("expected initial CNAME cutover failure to return error")
	}
	errDom, _ := gw.telemetry.GetEdgeDomain(ctx, domUnsynced.ID)
	if errDom.SmartDNS.CFCNAMESynced || errDom.SmartDNS.CFCNAMEStatus != "error" {
		t.Fatalf("expected initial cutover failure to set synced=false status=error, got synced=%v status=%q", errDom.SmartDNS.CFCNAMESynced, errDom.SmartDNS.CFCNAMEStatus)
	}
}

func TestHeartbeatBackoffAndFilteredTLSErrorLogger(t *testing.T) {
	t.Parallel()

	cases := []struct {
		failures int
		want     time.Duration
	}{
		{0, 0},
		{1, 2 * time.Second},
		{2, 5 * time.Second},
		{3, 10 * time.Second},
		{4, 20 * time.Second},
		{5, 30 * time.Second},
		{12, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := agentHeartbeatBackoff(tc.failures); got != tc.want {
			t.Fatalf("agentHeartbeatBackoff(%d) = %s, want %s", tc.failures, got, tc.want)
		}
	}

	var buf bytes.Buffer
	w := &filteredTLSErrorWriter{dst: &buf}

	noise := []string{
		"http: TLS handshake error from 198.51.100.5:12345: missing server name\n",
		"http: TLS handshake error from 198.51.100.5:12346: agent domain is not configured yet\n",
		"http: TLS handshake error from 198.51.100.5:12347: tls: first record does not look like a TLS handshake\n",
		"http: TLS handshake error from 198.51.100.5:12348: tls: client sent an HTTP request to an HTTPS server\n",
		"http: TLS handshake error from 198.51.100.5:12349: EOF\n",
	}
	for _, msg := range noise {
		if _, err := w.Write([]byte(msg)); err != nil {
			t.Fatalf("Write noise failed: %v", err)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("expected scanner TLS noise to be dropped, got: %q", buf.String())
	}

	realErr := "http: panic serving 198.51.100.9:5555: unexpected nil pointer\n"
	otherTLS := "http: TLS handshake error from 198.51.100.9:5556: x509: certificate signed by unknown authority\n"
	_, _ = w.Write([]byte(realErr))
	_, _ = w.Write([]byte(otherTLS))
	out := buf.String()
	if !strings.Contains(out, realErr) || !strings.Contains(out, otherTLS) {
		t.Fatalf("expected real server errors to be preserved, got: %q", out)
	}
}

func TestPlayingStoppedCancelsLingeringFlowAndHidesSession(t *testing.T) {
	t.Parallel()

	tr := newPlaybackTracker()
	conns := newConnectionTracker()
	defer conns.Close()

	var canceled atomic.Bool
	flow := conns.StartForIdentity(func() { canceled.Store(true) }, "198.51.100.77", http.MethodGet, "emby.example.test", "emby.example.test", "/emby/videos/1395611/stream.mkv", "stream", "Rex", "dev-iphone-1", "Rex")
	flow.AddDownload(10240)

	meta := playbackRequestMeta{
		ClientIP:     "198.51.100.77",
		DeviceID:     "dev-iphone-1",
		DeviceName:   "iPhone15,3",
		ClientName:   "Rex",
		UpstreamHost: "emby.example.test",
		Path:         "/emby/videos/1395611/stream.mkv",
		UserID:       "user-1",
		Flow:         flow,
	}
	_, _, blocked := tr.ObserveStreamStart(meta)
	if blocked {
		t.Fatalf("stream start unexpectedly blocked")
	}
	if snap := tr.Snapshot(); len(snap) != 1 {
		t.Fatalf("expected 1 active session before Stopped, got %d", len(snap))
	}

	// Emby client sends Stopped while the underlying TCP socket is still stalled / half-open.
	tr.ObservePlayingReport(playbackRequestMeta{
		ClientIP:     "198.51.100.77",
		DeviceID:     "dev-iphone-1",
		ClientName:   "Rex",
		UpstreamHost: "emby.example.test",
		Path:         "/emby/Sessions/Playing/Stopped",
		UserID:       "user-1",
	}, []byte(`{"ItemId":"1395611","PositionTicks":10830000000}`))

	if !canceled.Load() {
		t.Fatalf("expected Playing/Stopped to cancel lingering stream flow")
	}
	if snap := tr.Snapshot(); len(snap) != 0 {
		t.Fatalf("expected Stopped session to disappear immediately even if TCP stream lingered, got %+v", snap)
	}

	// Calling ObserveStreamEnd afterward must not double-count closedBytesOut or resurrect the session.
	tr.ObserveStreamEnd(meta, 10240)
	tr.mu.Lock()
	var bytesOut int64
	for _, s := range tr.sessions {
		bytesOut += s.closedBytesOut
	}
	tr.mu.Unlock()
	if bytesOut != 10240 {
		t.Fatalf("expected closedBytesOut == 10240 without double-counting, got %d", bytesOut)
	}
	if snap := tr.Snapshot(); len(snap) != 0 {
		t.Fatalf("expected Stopped session to stay hidden after ObserveStreamEnd, got %+v", snap)
	}
}

func TestStalledClientWriteIsAbortedByWatchdog(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for i := 0; i < 512; i++ { // Up to 32 MiB to saturate loopback TCP buffers quickly.
			if r.Context().Err() != nil {
				return
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	cfg := testConfig()
	cfg.AllowUnsigned = true
	cfg.AllowPrivateTargets = true
	cfg.ResponseTimeout = 5 * time.Second
	gw := New(cfg)
	defer gw.Close()
	gw.connections.SetWriteStallTimeout(250 * time.Millisecond)

	proxySrv := httptest.NewServer(gw)
	defer proxySrv.Close()

	addr := strings.TrimPrefix(proxySrv.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("DialTimeout: %v", err)
	}
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}

	reqLine := fmt.Sprintf("GET /%s/videos/1/stream.mkv HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upstream.URL, addr)
	if _, err := io.WriteString(conn, reqLine); err != nil {
		t.Fatalf("WriteString: %v", err)
	}

	// Read only a small slice of the response headers, then stop reading to induce a TCP write stall.
	buf := make([]byte, 64)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("initial Read: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(gw.connections.Snapshot()) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("stalled connection was not aborted by watchdog within timeout; remaining=%+v", gw.connections.Snapshot())
}
