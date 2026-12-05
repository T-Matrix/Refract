package gateway

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultImageCacheMaxMB      = 256
	defaultImageCacheTTLSeconds = 86400
	maxImageCacheEntryBytes     = 16 << 20 // 16 MiB per cover/backdrop image
	maxImageCacheKeyBytes       = 1024
	maxImageCacheEntries        = 50000
	imageCacheEntryOverhead     = 192
)

var reCacheableEmbyImagePath = regexp.MustCompile(`(?i)^(?:/[^/?#]+)?(?:/emby)?/(?:items|users|genres|studios|persons|artists|musicgenres)/[^/?#]+/images/[^?#]+$`)

var imageCacheSafeQueryKeys = map[string]struct{}{
	"tag":                  {},
	"maxwidth":             {},
	"maxheight":            {},
	"width":                {},
	"height":               {},
	"quality":              {},
	"format":               {},
	"fillwidth":            {},
	"fillheight":           {},
	"blur":                 {},
	"backgroundcolor":      {},
	"percentplayed":        {},
	"imgindex":             {},
	"addplayedindicator":   {},
	"unplayedcount":        {},
	"cropwhitespace":       {},
	"foregroundlayer":      {},
	"enableimageenhancers": {},
	"keepanimation":        {},
}

type imageCacheStats struct {
	Enabled            bool  `json:"enabled"`
	Hits               int64 `json:"hits"`
	Misses             int64 `json:"misses"`
	Entries            int   `json:"entries"`
	UsedBytes          int64 `json:"used_bytes"`
	MaxBytes           int64 `json:"max_bytes"`
	SavedBytes         int64 `json:"saved_bytes"`
	NotModifiedHits    int64 `json:"not_modified_hits,omitempty"`
	SavedOutboundBytes int64 `json:"saved_outbound_bytes,omitempty"`
}

type imageCacheEntry struct {
	key         string
	contentType string
	etag        string
	cachedAt    time.Time
	body        []byte
	sizeBytes   int64
	expiresAt   time.Time
}

// imageEdgeCache stores Emby/Jellyfin poster, thumb, and backdrop images in a
// bounded LRU cache while never caching video/audio streams or auth JSON.
type imageEdgeCache struct {
	enabled atomic.Bool

	mu        sync.Mutex
	maxBytes  int64
	usedBytes int64
	ttl       time.Duration
	entries   map[string]*list.Element
	lru       *list.List

	hits               atomic.Int64
	misses             atomic.Int64
	savedBytes         atomic.Int64
	notModifiedHits    atomic.Int64
	savedOutboundBytes atomic.Int64
}

func newImageEdgeCache(enabled bool, maxMB, ttlSec int) *imageEdgeCache {
	c := &imageEdgeCache{
		entries: make(map[string]*list.Element),
		lru:     list.New(),
	}
	c.Configure(enabled, maxMB, ttlSec)
	return c
}

func (c *imageEdgeCache) Configure(enabled bool, maxMB, ttlSec int) {
	if c == nil {
		return
	}
	if maxMB <= 0 {
		maxMB = defaultImageCacheMaxMB
	}
	if maxMB < 16 {
		maxMB = 16
	}
	if maxMB > 4096 {
		maxMB = 4096
	}
	if ttlSec <= 0 {
		ttlSec = defaultImageCacheTTLSeconds
	}
	if ttlSec < 60 {
		ttlSec = 60
	}
	if ttlSec > 604800 {
		ttlSec = 604800
	}
	c.enabled.Store(enabled)

	c.mu.Lock()
	c.maxBytes = int64(maxMB) << 20
	c.ttl = time.Duration(ttlSec) * time.Second
	if !enabled {
		c.clearLocked()
	} else {
		c.evictOverflowLocked()
	}
	c.mu.Unlock()
}

func (c *imageEdgeCache) Enabled() bool {
	return c != nil && c.enabled.Load()
}

func (c *imageEdgeCache) TTL() time.Duration {
	if c == nil {
		return time.Duration(defaultImageCacheTTLSeconds) * time.Second
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ttl <= 0 {
		return time.Duration(defaultImageCacheTTLSeconds) * time.Second
	}
	return c.ttl
}

func (c *imageEdgeCache) clearLocked() {
	c.entries = make(map[string]*list.Element)
	c.lru = list.New()
	c.usedBytes = 0
}

func (c *imageEdgeCache) removeElementLocked(el *list.Element) {
	if el == nil {
		return
	}
	item := el.Value.(*imageCacheEntry)
	c.lru.Remove(el)
	delete(c.entries, item.key)
	sz := item.sizeBytes
	if sz <= 0 {
		sz = int64(len(item.body))
	}
	c.usedBytes -= sz
	if c.usedBytes < 0 {
		c.usedBytes = 0
	}
}

func (c *imageEdgeCache) evictOverflowLocked() {
	for (c.usedBytes > c.maxBytes || len(c.entries) > maxImageCacheEntries) && c.lru.Len() > 0 {
		c.removeElementLocked(c.lru.Back())
	}
}

// Get looks up a cached Emby image by canonical key and records hit/miss metrics.
func (c *imageEdgeCache) Get(key string, now time.Time) (imageCacheEntry, bool) {
	return c.get(key, now, true)
}

func (c *imageEdgeCache) GetNoStats(key string, now time.Time) (imageCacheEntry, bool) {
	return c.get(key, now, false)
}

func (c *imageEdgeCache) get(key string, now time.Time, countSaved bool) (imageCacheEntry, bool) {
	if c == nil || !c.enabled.Load() || key == "" {
		return imageCacheEntry{}, false
	}
	c.mu.Lock()
	el, ok := c.entries[key]
	if !ok {
		c.mu.Unlock()
		c.misses.Add(1)
		return imageCacheEntry{}, false
	}
	entry := el.Value.(*imageCacheEntry)
	if !now.Before(entry.expiresAt) {
		c.removeElementLocked(el)
		c.mu.Unlock()
		c.misses.Add(1)
		return imageCacheEntry{}, false
	}
	c.lru.MoveToFront(el)
	copied := *entry
	c.mu.Unlock()
	c.hits.Add(1)
	if countSaved {
		c.savedBytes.Add(int64(len(copied.body)))
	}
	return copied, true
}

func isCacheableImageContentType(contentType string) bool {
	lowerCT := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	return strings.HasPrefix(lowerCT, "image/") && lowerCT != "image/svg+xml"
}

// Put stores an image payload up to maxImageCacheEntryBytes under the canonical cache key.
func (c *imageEdgeCache) Put(key, contentType string, body []byte, now time.Time) (string, time.Time, bool) {
	if c == nil || !c.enabled.Load() || key == "" || len(key) > maxImageCacheKeyBytes || len(body) == 0 || len(body) > maxImageCacheEntryBytes {
		return "", time.Time{}, false
	}
	if !isCacheableImageContentType(contentType) {
		return "", time.Time{}, false
	}
	trimmedCT := strings.TrimSpace(contentType)
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:12]) + `"`
	cachedAt := now.UTC().Truncate(time.Second)
	entryBytes := int64(len(body) + len(key) + len(trimmedCT) + len(etag) + imageCacheEntryOverhead)

	c.mu.Lock()
	if !c.enabled.Load() || entryBytes > c.maxBytes {
		c.mu.Unlock()
		return "", time.Time{}, false
	}
	cloned := append([]byte(nil), body...)
	if old, ok := c.entries[key]; ok {
		c.removeElementLocked(old)
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = time.Duration(defaultImageCacheTTLSeconds) * time.Second
	}
	entry := &imageCacheEntry{
		key:         key,
		contentType: trimmedCT,
		etag:        etag,
		cachedAt:    cachedAt,
		body:        cloned,
		sizeBytes:   entryBytes,
		expiresAt:   now.Add(ttl),
	}
	el := c.lru.PushFront(entry)
	c.entries[key] = el
	c.usedBytes += entryBytes
	c.evictOverflowLocked()
	c.mu.Unlock()
	return etag, cachedAt, true
}

// RecordNotModified records an HTTP 304 cache hit that avoided sending body bytes downstream.
func (c *imageEdgeCache) RecordNotModified(savedOutbound int64) {
	if c != nil && savedOutbound > 0 {
		c.notModifiedHits.Add(1)
		c.savedOutboundBytes.Add(savedOutbound)
	}
}

// Purge clears all cached image entries and returns the number evicted.
func (c *imageEdgeCache) Purge() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	n := len(c.entries)
	c.clearLocked()
	c.mu.Unlock()
	return n
}

func (c *imageEdgeCache) Stats() imageCacheStats {
	if c == nil {
		return imageCacheStats{}
	}
	c.mu.Lock()
	entries := len(c.entries)
	used := c.usedBytes
	maxBytes := c.maxBytes
	c.mu.Unlock()
	return imageCacheStats{
		Enabled:            c.enabled.Load(),
		Hits:               c.hits.Load(),
		Misses:             c.misses.Load(),
		Entries:            entries,
		UsedBytes:          used,
		MaxBytes:           maxBytes,
		SavedBytes:         c.savedBytes.Load(),
		NotModifiedHits:    c.notModifiedHits.Load(),
		SavedOutboundBytes: c.savedOutboundBytes.Load(),
	}
}

func isCacheableEmbyImagePath(urlPath string) bool {
	return reCacheableEmbyImagePath.MatchString(strings.TrimSpace(urlPath))
}

func normalizeImageCacheHost(scheme, host string) string {
	host = strings.TrimSpace(host)
	if h, port, err := net.SplitHostPort(host); err == nil {
		lh := strings.TrimSuffix(strings.ToLower(h), ".")
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			if strings.Contains(lh, ":") {
				return "[" + lh + "]"
			}
			return lh
		}
		return net.JoinHostPort(lh, port)
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func imageAcceptVariant(acceptHeader string) string {
	lower := strings.ToLower(acceptHeader)
	if strings.Contains(lower, "image/avif") {
		return "avif"
	}
	if strings.Contains(lower, "image/webp") {
		return "webp"
	}
	return ""
}

// embyImageCacheKey builds a normalized cache key preserving only image-rendering
// query parameters and stripping all user/device/signature credentials.
func embyImageCacheKey(target *url.URL, acceptHeader string) string {
	if target == nil {
		return ""
	}
	q := target.Query()
	merged := make(map[string][]string, len(q))
	hasExplicitFormat := false
	for k, vals := range q {
		lk := strings.ToLower(strings.TrimSpace(k))
		if _, safe := imageCacheSafeQueryKeys[lk]; !safe {
			continue
		}
		for _, v := range vals {
			tv := strings.TrimSpace(v)
			merged[lk] = append(merged[lk], tv)
			if lk == "format" && tv != "" {
				hasExplicitFormat = true
			}
		}
	}
	keys := make([]string, 0, len(merged))
	for lk := range merged {
		keys = append(keys, lk)
	}
	sort.Strings(keys)
	scheme := strings.ToLower(target.Scheme)
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	b.WriteString(normalizeImageCacheHost(scheme, target.Host))
	b.WriteString(strings.ToLower(target.EscapedPath()))
	sep := '?'
	for _, lk := range keys {
		vals := merged[lk]
		sort.Strings(vals)
		for _, v := range vals {
			b.WriteRune(sep)
			sep = '&'
			b.WriteString(url.QueryEscape(lk))
			b.WriteByte('=')
			b.WriteString(url.QueryEscape(v))
		}
	}
	if !hasExplicitFormat {
		if variant := imageAcceptVariant(acceptHeader); variant != "" {
			b.WriteRune(sep)
			b.WriteString("__fmt=")
			b.WriteString(variant)
		}
	}
	key := b.String()
	if len(key) > maxImageCacheKeyBytes {
		return ""
	}
	return key
}

func stripWeakETagPrefix(tag string) string {
	tag = strings.TrimSpace(tag)
	if len(tag) >= 2 && (tag[0] == 'W' || tag[0] == 'w') && tag[1] == '/' {
		return strings.TrimSpace(tag[2:])
	}
	return tag
}

func etagMatches(rawINM, entryETag string) bool {
	if entryETag == "" {
		return false
	}
	trimmed := strings.TrimSpace(rawINM)
	if trimmed == "" {
		return false
	}
	if trimmed == "*" {
		return true
	}
	want := stripWeakETagPrefix(entryETag)
	for _, part := range strings.Split(trimmed, ",") {
		cand := stripWeakETagPrefix(part)
		if cand == "*" || cand == want {
			return true
		}
	}
	return false
}

func ifModifiedSinceMatches(rawIMS string, modTime time.Time) bool {
	if modTime.IsZero() {
		return false
	}
	ims, err := http.ParseTime(strings.TrimSpace(rawIMS))
	if err != nil {
		return false
	}
	return !modTime.UTC().Truncate(time.Second).After(ims.UTC().Truncate(time.Second))
}

func writeCachedImageResponse(w http.ResponseWriter, r *http.Request, entry imageCacheEntry, ttl time.Duration, reqOrigin, publicBase string) (notModified bool) {
	hdr := w.Header()
	hdr.Del("Server")
	hdr.Del("X-Powered-By")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("X-Refract-Cache", "HIT")
	if entry.etag != "" {
		hdr.Set("ETag", entry.etag)
	}
	if !entry.cachedAt.IsZero() {
		hdr.Set("Last-Modified", entry.cachedAt.UTC().Format(http.TimeFormat))
	}
	ttlSec := max(60, int(ttl/time.Second))
	hdr.Set("Cache-Control", "public, max-age="+strconv.Itoa(ttlSec))
	if entry.contentType != "" {
		hdr.Set("Content-Type", entry.contentType)
	}
	hdr.Set("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges, Location, Content-Location, ETag, Last-Modified, X-Refract-Cache, X-Emby-Auth-Token, X-MediaBrowser-Auth-Token")
	hdr.Add("Vary", "Accept")
	publicOrigin := strings.TrimRight(strings.TrimSpace(publicBase), "/")
	if reqOrigin != "" && publicOrigin != "" && strings.EqualFold(reqOrigin, publicOrigin) {
		hdr.Set("Access-Control-Allow-Origin", reqOrigin)
		hdr.Set("Access-Control-Allow-Credentials", "true")
		hdr.Add("Vary", "Origin")
	} else {
		hdr.Set("Access-Control-Allow-Origin", "*")
		if reqOrigin != "" {
			hdr.Add("Vary", "Origin")
		}
	}
	if inm := strings.TrimSpace(strings.Join(r.Header.Values("If-None-Match"), ",")); inm != "" {
		if etagMatches(inm, entry.etag) {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	} else if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" {
		if ifModifiedSinceMatches(ims, entry.cachedAt) {
			w.WriteHeader(http.StatusNotModified)
			return true
		}
	}
	hdr.Set("Content-Length", strconv.Itoa(len(entry.body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(entry.body)
	}
	return false
}
