package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestEmbyImageEdgeCacheHitMissAndPurge(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	imgPayload := []byte("fake-jpeg-poster-bytes-0123456789")
	vidPayload := []byte("video-stream-payload")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch {
		case strings.Contains(r.URL.Path, "/Images/"):
			w.Header().Set("Content-Type", "image/jpeg")
			_, _ = w.Write(imgPayload)
		default:
			w.Header().Set("Content-Type", "video/mp4")
			_, _ = w.Write(vidPayload)
		}
	}))
	defer upstream.Close()

	cfg := testConfig()
	cfg.AllowPrivateTargets = true
	cfg.DefaultUpstream = mustURL(t, upstream.URL)
	cfg.AllowedUpstreams = []TargetPattern{patternFromURL(cfg.DefaultUpstream)}
	cfg.DisableCache = true
	cfg.ImageCacheEnabled = true
	cfg.ImageCacheMaxMB = 32
	cfg.ImageCacheTTLSeconds = 3600

	gw, err := NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked: %v", err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	// 1. First request misses cache and populates LRU.
	resp1, err := http.Get(srv.URL + "/emby/Items/123/Images/Primary?tag=abc&maxWidth=400&api_key=secret_token_one")
	if err != nil {
		t.Fatalf("GET #1: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(body1) != string(imgPayload) || resp1.Header.Get("X-Refract-Cache") != "MISS" {
		t.Fatalf("GET #1 status=%d cache=%q body=%q", resp1.StatusCode, resp1.Header.Get("X-Refract-Cache"), body1)
	}
	etag := resp1.Header.Get("ETag")
	if etag == "" || upstreamHits.Load() != 1 {
		t.Fatalf("expected etag & upstreamHits=1, got etag=%q hits=%d", etag, upstreamHits.Load())
	}

	// 2. Second request with DIFFERENT api_key/DeviceId must hit cache without calling upstream.
	resp2, err := http.Get(srv.URL + "/emby/Items/123/Images/Primary?tag=abc&maxWidth=400&api_key=secret_token_two&DeviceId=other")
	if err != nil {
		t.Fatalf("GET #2: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-Refract-Cache") != "HIT" || string(body2) != string(imgPayload) {
		t.Fatalf("GET #2 status=%d cache=%q", resp2.StatusCode, resp2.Header.Get("X-Refract-Cache"))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected upstreamHits still 1 after cache HIT, got %d", upstreamHits.Load())
	}

	// 3. Conditional If-None-Match returns 304 directly from cache.
	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/emby/Items/123/Images/Primary?tag=abc&maxWidth=400", nil)
	req3.Header.Set("If-None-Match", etag)
	resp3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("GET #3: %v", err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusNotModified || upstreamHits.Load() != 1 {
		t.Fatalf("expected 304 and upstreamHits=1, got status=%d hits=%d", resp3.StatusCode, upstreamHits.Load())
	}

	// 4. Video stream is NEVER cached even when image cache is enabled.
	respVid, err := http.Get(srv.URL + "/emby/Videos/123/stream")
	if err != nil {
		t.Fatalf("GET video: %v", err)
	}
	respVid.Body.Close()
	if respVid.Header.Get("X-Refract-Cache") != "" || upstreamHits.Load() != 2 {
		t.Fatalf("video must bypass image cache, cache=%q hits=%d", respVid.Header.Get("X-Refract-Cache"), upstreamHits.Load())
	}

	// 5. Purge clears cache so next image request hits upstream again.
	if evicted := gw.imageCache.Purge(); evicted != 1 {
		t.Fatalf("expected 1 evicted entry, got %d", evicted)
	}
	resp4, err := http.Get(srv.URL + "/emby/Items/123/Images/Primary?tag=abc&maxWidth=400")
	if err != nil {
		t.Fatalf("GET #4 after purge: %v", err)
	}
	resp4.Body.Close()
	if resp4.Header.Get("X-Refract-Cache") != "MISS" || upstreamHits.Load() != 3 {
		t.Fatalf("expected MISS after purge, cache=%q hits=%d", resp4.Header.Get("X-Refract-Cache"), upstreamHits.Load())
	}
}

func TestRedirectPassthroughPolicies(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-pan":
			http.Redirect(w, r, "https://cdn-pan.example.test/file.mkv?sig=1", http.StatusFound)
		case "/redirect-other":
			http.Redirect(w, r, "https://other-origin.example.test/file.mkv", http.StatusFound)
		case "/redirect-private":
			http.Redirect(w, r, "http://127.0.0.1:9999/secret", http.StatusFound)
		case "/redirect-self":
			http.Redirect(w, r, "/emby/web/index.html", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	cfg := testConfig()
	cfg.AllowPrivateTargets = true
	cfg.DefaultUpstream = mustURL(t, upstream.URL)
	cfg.AllowedUpstreams = []TargetPattern{patternFromURL(cfg.DefaultUpstream)}

	gw, err := NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked: %v", err)
	}
	defer gw.Close()
	srv := httptest.NewServer(gw)
	defer srv.Close()

	noRedirectClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Default mode ("proxy") signs/wraps external 302 targets through gateway.
	resProxy, _ := noRedirectClient.Get(srv.URL + "/redirect-pan")
	resProxy.Body.Close()
	locProxy := resProxy.Header.Get("Location")
	if !strings.HasPrefix(locProxy, srv.URL+"/https://cdn-pan.example.test/") || resProxy.Header.Get("X-Refract-Redirect") != "" {
		t.Fatalf("expected proxied 302 in proxy mode, got loc=%q hdr=%q", locProxy, resProxy.Header.Get("X-Refract-Redirect"))
	}

	// 2. "direct_matched" passes matched host straight to client while proxying unmatched hosts.
	nextCfg := cfg
	nextCfg.RedirectMode = redirectModeDirectMatched
	nextCfg.RedirectRules = "*.example.test\n!other-origin.example.test" // note: validate ignores !, test explicit host below
	nextCfg.RedirectRules = "cdn-pan.example.test"
	gw.applyRuntimeConfig(nextCfg)

	resMatched, _ := noRedirectClient.Get(srv.URL + "/redirect-pan")
	resMatched.Body.Close()
	if resMatched.Header.Get("Location") != "https://cdn-pan.example.test/file.mkv?sig=1" || resMatched.Header.Get("X-Refract-Redirect") != "direct" {
		t.Fatalf("expected direct 302 for matched host, got loc=%q hdr=%q", resMatched.Header.Get("Location"), resMatched.Header.Get("X-Refract-Redirect"))
	}
	resUnmatched, _ := noRedirectClient.Get(srv.URL + "/redirect-other")
	resUnmatched.Body.Close()
	if !strings.HasPrefix(resUnmatched.Header.Get("Location"), srv.URL+"/https://other-origin.example.test/") || resUnmatched.Header.Get("X-Refract-Redirect") != "" {
		t.Fatalf("expected proxied 302 for unmatched host, got loc=%q", resUnmatched.Header.Get("Location"))
	}

	// 3. "direct_all" with exception rule + private/self-origin SSRF guards.
	allCfg := cfg
	allCfg.RedirectMode = redirectModeDirectAll
	allCfg.RedirectRules = "other-origin.example.test"
	gw.applyRuntimeConfig(allCfg)

	resAllDirect, _ := noRedirectClient.Get(srv.URL + "/redirect-pan")
	resAllDirect.Body.Close()
	if resAllDirect.Header.Get("Location") != "https://cdn-pan.example.test/file.mkv?sig=1" || resAllDirect.Header.Get("X-Refract-Redirect") != "direct" {
		t.Fatalf("expected direct 302 in direct_all, got loc=%q", resAllDirect.Header.Get("Location"))
	}
	resAllException, _ := noRedirectClient.Get(srv.URL + "/redirect-other")
	resAllException.Body.Close()
	if !strings.HasPrefix(resAllException.Header.Get("Location"), srv.URL+"/https://other-origin.example.test/") {
		t.Fatalf("expected exception host to stay proxied, got %q", resAllException.Header.Get("Location"))
	}
	// Private IP redirect must never passthrough as direct.
	uPriv, _ := url.Parse("http://127.0.0.1:9999/secret")
	if shouldPassthroughRedirect(redirectModeDirectAll, nil, uPriv, cfg.DefaultUpstream, cfg.DefaultUpstream, nil, false) {
		t.Fatal("private IP redirect must never passthrough directly")
	}
	// Same origin default upstream must never passthrough directly.
	uSelf, _ := url.Parse(cfg.DefaultUpstream.String() + "/emby/web/index.html")
	if shouldPassthroughRedirect(redirectModeDirectAll, nil, uSelf, cfg.DefaultUpstream, cfg.DefaultUpstream, nil, true) {
		t.Fatal("same-origin default upstream redirect must never bypass proxy")
	}
	// Same origin public base, localhost, and host.docker.internal must never passthrough even when allowPrivate=true.
	pubBase, _ := url.Parse("https://proxy.example.com")
	uPub, _ := url.Parse("https://proxy.example.com/emby/web/index.html")
	uLocal, _ := url.Parse("http://localhost:8096/emby/web/index.html")
	uDocker, _ := url.Parse("http://host.docker.internal:8096/video.mkv")
	for _, blocked := range []*url.URL{uPub, uLocal, uDocker} {
		if shouldPassthroughRedirect(redirectModeDirectAll, nil, blocked, cfg.DefaultUpstream, cfg.DefaultUpstream, pubBase, true) {
			t.Fatalf("direct_all must never passthrough redirect to %s", blocked.String())
		}
	}
}

func TestAccountWatchLeaderboard(t *testing.T) {
	t.Parallel()

	ctrl := newControllerTestGateway(t)
	ctx := context.Background()
	now := time.Now().Unix()

	err := ctrl.telemetry.UpsertWatchHistory(ctx, []playbackSessionSnapshot{
		{
			SessionKey: "nd1|dev|dev-a|emby.example.test|100", NodeID: "nd1", NodeName: "Node1",
			UserName: "alice", ClientIP: "198.51.100.10", ClientName: "Infuse", DeviceName: "iPhone",
			UpstreamHost: "emby.example.test", ItemID: "100", Title: "Episode 1", BytesOut: 500 << 20,
			PositionSec: 1200, DurationSec: 2400, StartedAt: now - 1500, LastSeenAt: now - 60,
		},
		{
			SessionKey: "nd1|dev|dev-b|emby.example.test|101", NodeID: "nd1", NodeName: "Node1",
			UserName: "alice", ClientIP: "198.51.100.11", ClientName: "SenPlayer", DeviceName: "Mac",
			UpstreamHost: "emby.example.test", ItemID: "101", Title: "Episode 2", BytesOut: 300 << 20,
			PositionSec: 600, DurationSec: 2400, StartedAt: now - 700, LastSeenAt: now - 10,
		},
	})
	if err != nil {
		t.Fatalf("UpsertWatchHistory: %v", err)
	}

	stats, err := ctrl.telemetry.AccountWatchStats(ctx, "7d", "all", nil, 20)
	if err != nil {
		t.Fatalf("AccountWatchStats: %v", err)
	}
	if len(stats) != 1 || stats[0].UserName != "alice" || stats[0].Sessions != 2 || stats[0].BytesOut != (800<<20) || stats[0].UniqueDevices != 2 || stats[0].UniqueIPs != 2 {
		t.Fatalf("unexpected account stats: %+v", stats)
	}
}

func TestAgentHTTP3ServerLifecycle(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"edge.example.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}

	h3Srv, err := StartAgentHTTP3("127.0.0.1:0", tlsCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	if err != nil {
		t.Fatalf("StartAgentHTTP3: %v", err)
	}
	defer h3Srv.Close()

	wrapped := h3Srv.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://edge.example.test/_gateway/health", nil))
	altSvc := rec.Header().Get("Alt-Svc")
	if !strings.Contains(altSvc, `h3=":`) {
		t.Fatalf("expected Alt-Svc header with h3 port, got %q", altSvc)
	}
	if err := h3Srv.Close(); err != nil {
		t.Fatalf("Close HTTP/3 server: %v", err)
	}
}

func TestEmbyImageEdgeCacheSetCookieAcceptPortCaseAnd304(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	pngPayload := []byte("fake-png-poster-payload-for-emby-cache")
	webpPayload := []byte("fake-webp-poster-payload")
	svgPayload := []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch {
		case r.URL.Path == "/emby/Items/777/Images/Svg":
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write(svgPayload)
		case r.URL.Path == "/emby/Items/777/Images/Encoded":
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("fake-brotli-compressed-bytes"))
		case r.URL.Path == "/emby/Items/777/Images/NotMod":
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNotModified)
		case r.URL.Path == "/emby/Items/777/Images/Private":
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Cache-Control", "private, max-age=60")
			_, _ = w.Write(pngPayload)
		case r.URL.Path == "/emby/Items/777/Images/NoStore":
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(pngPayload)
		case strings.EqualFold(r.URL.Path, "/emby/Items/777/Images/Primary"):
			w.Header().Set("Set-Cookie", "server_name_session=cf123456; Max-Age=86400; httponly; Path=/")
			w.Header().Set("Pragma", "no-cache")
			w.Header().Set("Expires", "0")
			w.Header().Set("Cache-Control", "no-cache")
			if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "image/webp") {
				w.Header().Set("Content-Type", "image/webp")
				_, _ = w.Write(webpPayload)
			} else {
				w.Header().Set("Content-Type", "image/png")
				_, _ = w.Write(pngPayload)
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer upstream.Close()

	cfg := testConfig()
	cfg.AllowPrivateTargets = true
	cfg.AllowUnsigned = true
	cfg.DisableCache = true
	cfg.ImageCacheEnabled = true
	cfg.ImageCacheMaxMB = 32
	cfg.ImageCacheTTLSeconds = 3600

	gw, err := NewChecked(cfg)
	if err != nil {
		t.Fatalf("NewChecked: %v", err)
	}
	defer gw.Close()
	gw.transport.Swap(&http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	})
	srv := httptest.NewServer(gw)
	defer srv.Close()

	upURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Upstream emitting Set-Cookie, Pragma: no-cache, Expires: 0 with DisableCache=true must still cache.
	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/Items/777/Images/Primary?tag=abc", nil)
	req1.Header.Set("Accept", "*/*")
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("GET #1: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || string(body1) != string(pngPayload) || resp1.Header.Get("X-Refract-Cache") != "MISS" {
		t.Fatalf("GET #1 status=%d cache=%q body=%q", resp1.StatusCode, resp1.Header.Get("X-Refract-Cache"), body1)
	}
	if resp1.Header.Get("Cache-Control") != "public, max-age=3600" || resp1.Header.Get("Pragma") != "" || resp1.Header.Get("Expires") != "" {
		t.Fatalf("unexpected cache headers on MISS: cc=%q pragma=%q expires=%q", resp1.Header.Get("Cache-Control"), resp1.Header.Get("Pragma"), resp1.Header.Get("Expires"))
	}
	etag := resp1.Header.Get("ETag")
	lastMod := resp1.Header.Get("Last-Modified")
	if etag == "" || lastMod == "" {
		t.Fatalf("missing ETag=%q or Last-Modified=%q", etag, lastMod)
	}

	// 2. HIT on lowercase path without leaked Set-Cookie.
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/items/777/images/primary?tag=abc&api_key=another", nil)
	req2.Header.Set("Accept", "*/*")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("GET #2: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-Refract-Cache") != "HIT" || string(body2) != string(pngPayload) {
		t.Fatalf("GET #2 status=%d cache=%q body=%q", resp2.StatusCode, resp2.Header.Get("X-Refract-Cache"), body2)
	}
	if resp2.Header.Get("Set-Cookie") != "" {
		t.Fatalf("cache HIT must not emit upstream Set-Cookie, got %q", resp2.Header.Get("Set-Cookie"))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected upstreamHits=1 after case-normalized HIT, got %d", upstreamHits.Load())
	}

	// 3. Port normalization check: https://example.com:443 and https://EXAMPLE.COM must produce identical cache keys.
	kA := embyImageCacheKey(mustURL(t, "https://Example.Com:443/emby/Items/777/Images/Primary?tag=abc"), "*/*")
	kB := embyImageCacheKey(mustURL(t, "https://example.com/emby/items/777/images/primary?tag=abc&api_key=x"), "*/*")
	if kA != kB {
		t.Fatalf("expected port & case normalized key match, got %q vs %q", kA, kB)
	}

	// 4. Accept: image/webp gets its own cached variant and shares subsequent HITs.
	reqWebp1, _ := http.NewRequest(http.MethodGet, srv.URL+"/https://"+upURL.Host+"/emby/Items/777/Images/Primary?tag=abc", nil)
	reqWebp1.Header.Set("Accept", "image/webp,*/*")
	respWebp1, err := http.DefaultClient.Do(reqWebp1)
	if err != nil {
		t.Fatalf("GET webp #1: %v", err)
	}
	bWebp1, _ := io.ReadAll(respWebp1.Body)
	respWebp1.Body.Close()
	if respWebp1.Header.Get("X-Refract-Cache") != "MISS" || string(bWebp1) != string(webpPayload) {
		t.Fatalf("webp #1 cache=%q body=%q", respWebp1.Header.Get("X-Refract-Cache"), bWebp1)
	}
	reqWebp2, _ := http.NewRequest(http.MethodGet, srv.URL+"/https://"+upURL.Host+"/emby/Items/777/Images/Primary?tag=abc", nil)
	reqWebp2.Header.Set("Accept", "image/webp,*/*")
	respWebp2, err := http.DefaultClient.Do(reqWebp2)
	if err != nil {
		t.Fatalf("GET webp #2: %v", err)
	}
	bWebp2, _ := io.ReadAll(respWebp2.Body)
	respWebp2.Body.Close()
	if respWebp2.Header.Get("X-Refract-Cache") != "HIT" || string(bWebp2) != string(webpPayload) || upstreamHits.Load() != 2 {
		t.Fatalf("webp #2 cache=%q body=%q hits=%d", respWebp2.Header.Get("X-Refract-Cache"), bWebp2, upstreamHits.Load())
	}

	// 5. Weak ETag, multi-ETag, and If-Modified-Since all return 304 Not Modified with 0 body bytes and record outbound savings.
	for _, hdr := range []struct {
		name string
		val  string
	}{
		{"If-None-Match", "W/" + etag},
		{"If-None-Match", `"other-etag", ` + etag},
		{"If-Modified-Since", lastMod},
	} {
		req304, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/Items/777/Images/Primary?tag=abc", nil)
		req304.Header.Set("Accept", "*/*")
		req304.Header.Set(hdr.name, hdr.val)
		resp304, err := http.DefaultClient.Do(req304)
		if err != nil {
			t.Fatalf("GET 304 (%s): %v", hdr.name, err)
		}
		b304, _ := io.ReadAll(resp304.Body)
		resp304.Body.Close()
		if resp304.StatusCode != http.StatusNotModified || len(b304) != 0 || resp304.Header.Get("X-Refract-Cache") != "HIT" {
			t.Fatalf("expected 304 HIT empty body for %s=%q, got status=%d len=%d cache=%q", hdr.name, hdr.val, resp304.StatusCode, len(b304), resp304.Header.Get("X-Refract-Cache"))
		}
	}
	stats := gw.imageCache.Stats()
	if stats.NotModifiedHits != 3 || stats.SavedOutboundBytes != int64(3*len(pngPayload)) {
		t.Fatalf("unexpected 304 stats: %+v", stats)
	}

	// 6. Upstream 304 keeps public Cache-Control for images while API JSON keeps no-store under DisableCache=true.
	reqNotMod, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/Items/777/Images/NotMod", nil)
	respNotMod, err := http.DefaultClient.Do(reqNotMod)
	if err != nil {
		t.Fatalf("GET NotMod: %v", err)
	}
	respNotMod.Body.Close()
	if respNotMod.StatusCode != http.StatusNotModified || respNotMod.Header.Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("upstream 304 image headers: status=%d cc=%q", respNotMod.StatusCode, respNotMod.Header.Get("Cache-Control"))
	}
	respAPI, err := http.Get(srv.URL + "/" + upstream.URL + "/emby/Users/Me")
	if err != nil {
		t.Fatalf("GET API: %v", err)
	}
	respAPI.Body.Close()
	if respAPI.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("non-image API must keep no-store under DisableCache=true, got %q", respAPI.Header.Get("Cache-Control"))
	}

	// 7. SVG, Content-Encoding: gzip, and Range requests are not stored or served from image cache.
	respSVG, err := http.Get(srv.URL + "/" + upstream.URL + "/emby/Items/777/Images/Svg")
	if err != nil {
		t.Fatalf("GET SVG: %v", err)
	}
	respSVG.Body.Close()
	if respSVG.Header.Get("X-Refract-Cache") != "" {
		t.Fatalf("SVG must not be cached, got X-Refract-Cache=%q", respSVG.Header.Get("X-Refract-Cache"))
	}

	reqEnc, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/Items/777/Images/Encoded", nil)
	respEnc, err := http.DefaultClient.Do(reqEnc)
	if err != nil {
		t.Fatalf("GET Encoded: %v", err)
	}
	respEnc.Body.Close()
	if respEnc.Header.Get("X-Refract-Cache") != "" {
		t.Fatalf("content-encoded upstream image must not be stored raw, got X-Refract-Cache=%q", respEnc.Header.Get("X-Refract-Cache"))
	}

	for _, imgPath := range []string{"/emby/Items/777/Images/Private", "/emby/Items/777/Images/NoStore"} {
		respPriv, pErr := http.Get(srv.URL + "/" + upstream.URL + imgPath)
		if pErr != nil {
			t.Fatalf("GET %s: %v", imgPath, pErr)
		}
		respPriv.Body.Close()
		if respPriv.Header.Get("X-Refract-Cache") != "" {
			t.Fatalf("private/no-store upstream image %s must not be cached, got X-Refract-Cache=%q", imgPath, respPriv.Header.Get("X-Refract-Cache"))
		}
	}

	beforeRangeHits := upstreamHits.Load()
	reqRange, _ := http.NewRequest(http.MethodGet, srv.URL+"/"+upstream.URL+"/emby/Items/777/Images/Primary?tag=abc", nil)
	reqRange.Header.Set("Range", "bytes=0-10")
	reqRange.Header.Set("Accept", "*/*")
	respRange, err := http.DefaultClient.Do(reqRange)
	if err != nil {
		t.Fatalf("GET Range: %v", err)
	}
	respRange.Body.Close()
	if upstreamHits.Load() != beforeRangeHits+1 {
		t.Fatalf("Range request must bypass cache HIT and reach upstream")
	}
}

func TestAggregateImageCacheIncludesNotModifiedMetrics(t *testing.T) {
	t.Parallel()

	ctrl := &clusterController{
		live: map[string]*edgeNodeLiveState{
			"n1": {
				lastSeen: time.Now(),
				metrics: edgeNodeMetrics{
					ImageCache: &imageCacheStats{
						Enabled:            true,
						Hits:               10,
						Misses:             5,
						Entries:            4,
						UsedBytes:          1024,
						MaxBytes:           4096,
						SavedBytes:         5000,
						NotModifiedHits:    3,
						SavedOutboundBytes: 1500,
					},
				},
			},
			"n2": {
				lastSeen: time.Now(),
				metrics: edgeNodeMetrics{
					ImageCache: &imageCacheStats{
						Enabled:            true,
						Hits:               6,
						Misses:             2,
						Entries:            3,
						UsedBytes:          2048,
						MaxBytes:           4096,
						SavedBytes:         3000,
						NotModifiedHits:    2,
						SavedOutboundBytes: 900,
					},
				},
			},
		},
	}

	got := ctrl.AggregateImageCache(imageCacheStats{}, true)
	if !got.Enabled || got.Hits != 16 || got.Misses != 7 || got.Entries != 7 || got.SavedBytes != 8000 || got.NotModifiedHits != 5 || got.SavedOutboundBytes != 2400 {
		t.Fatalf("unexpected aggregated image cache stats: %+v", got)
	}
}
