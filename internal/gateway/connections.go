package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultStreamWriteStallTimeout = 90 * time.Second

type connectionFlow struct {
	id            string
	started       time.Time
	clientIP      string
	method        string
	host          string
	domain        string
	path          string
	category      string
	userAgent     string
	deviceID      string
	deviceName    string
	clientName    string
	mediaMu       sync.RWMutex
	mediaTitle    string
	mediaSubtitle string
	cancel        context.CancelFunc
	uploadTotal   atomic.Int64
	downloadTotal atomic.Int64
	uploadRate    atomic.Int64
	downloadRate  atomic.Int64
	lastUpload    int64
	lastDownload  int64
	inWrite       atomic.Bool
	writeEntered  atomic.Int64
	stallCanceled atomic.Bool
}

func (f *connectionFlow) BeginWrite() {
	if f == nil {
		return
	}
	f.writeEntered.Store(time.Now().UnixNano())
	f.inWrite.Store(true)
}

func (f *connectionFlow) EndWrite() {
	if f == nil {
		return
	}
	f.inWrite.Store(false)
}

func (f *connectionFlow) StalledWriteDuration(now time.Time) time.Duration {
	if f == nil || !f.inWrite.Load() {
		return 0
	}
	entered := f.writeEntered.Load()
	if entered <= 0 {
		return 0
	}
	return max(0, now.Sub(time.Unix(0, entered)))
}

func (f *connectionFlow) SetMediaInfo(title, subtitle string) {
	if f == nil {
		return
	}
	f.mediaMu.Lock()
	f.mediaTitle = title
	f.mediaSubtitle = subtitle
	f.mediaMu.Unlock()
}

func (f *connectionFlow) MediaInfo() (string, string) {
	if f == nil {
		return "", ""
	}
	f.mediaMu.RLock()
	t, s := f.mediaTitle, f.mediaSubtitle
	f.mediaMu.RUnlock()
	return t, s
}

type connectionSnapshot struct {
	ID            string `json:"id"`
	NodeID        string `json:"node_id,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
	StartedAt     int64  `json:"started_at"`
	DurationMS    int64  `json:"duration_ms"`
	ClientIP      string `json:"client_ip"`
	Location      string `json:"location"`
	Method        string `json:"method"`
	Host          string `json:"host"`
	Domain        string `json:"domain"`
	Path          string `json:"path"`
	Category      string `json:"category"`
	UserAgent     string `json:"user_agent"`
	ClientName    string `json:"client_name"`
	MediaTitle    string `json:"media_title,omitempty"`
	MediaSubtitle string `json:"media_subtitle,omitempty"`
	UploadBPS     int64  `json:"upload_bps"`
	DownloadBPS   int64  `json:"download_bps"`
	UploadTotal   int64  `json:"upload_total"`
	DownloadTotal int64  `json:"download_total"`
}

type activeTargetTraffic struct {
	Host        string `json:"host"`
	Domain      string `json:"domain"`
	BytesIn     int64  `json:"bytes_in"`
	BytesOut    int64  `json:"bytes_out"`
	Connections int64  `json:"connections"`
}

type connectionTracker struct {
	mu                sync.RWMutex
	items             map[string]*connectionFlow
	sequence          atomic.Uint64
	writeStallTimeout atomic.Int64
	stop              chan struct{}
	done              chan struct{}
	closeOnce         sync.Once
}

func newConnectionTracker() *connectionTracker {
	tracker := &connectionTracker{items: make(map[string]*connectionFlow), stop: make(chan struct{}), done: make(chan struct{})}
	tracker.writeStallTimeout.Store(int64(defaultStreamWriteStallTimeout))
	go tracker.run()
	return tracker
}

func (t *connectionTracker) SetWriteStallTimeout(d time.Duration) {
	if t == nil {
		return
	}
	t.writeStallTimeout.Store(int64(max(0, d)))
}

func (t *connectionTracker) run() {
	defer close(t.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			t.mu.RLock()
			items := make([]*connectionFlow, 0, len(t.items))
			for _, item := range t.items {
				items = append(items, item)
			}
			t.mu.RUnlock()
			now := time.Now()
			stallLimit := time.Duration(t.writeStallTimeout.Load())
			for _, item := range items {
				upload, download := item.uploadTotal.Load(), item.downloadTotal.Load()
				item.uploadRate.Store(max(0, upload-item.lastUpload))
				item.downloadRate.Store(max(0, download-item.lastDownload))
				item.lastUpload, item.lastDownload = upload, download
				if stallLimit > 0 && item.StalledWriteDuration(now) >= stallLimit && item.stallCanceled.CompareAndSwap(false, true) && item.cancel != nil {
					item.cancel()
				}
			}
		case <-t.stop:
			return
		}
	}
}

func (t *connectionTracker) Close() {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		t.mu.Lock()
		for _, item := range t.items {
			if item != nil && item.cancel != nil {
				item.cancel()
			}
		}
		t.mu.Unlock()
		close(t.stop)
		<-t.done
	})
}

func (t *connectionTracker) Start(cancel context.CancelFunc, clientIP, method, host, domain, path, category, userAgent string) *connectionFlow {
	return t.StartForDevice(cancel, clientIP, method, host, domain, path, category, userAgent, "")
}

func (t *connectionTracker) StartForDevice(cancel context.CancelFunc, clientIP, method, host, domain, path, category, userAgent, deviceID string) *connectionFlow {
	return t.StartForIdentity(cancel, clientIP, method, host, domain, path, category, userAgent, deviceID, "")
}

func (t *connectionTracker) StartForIdentity(cancel context.CancelFunc, clientIP, method, host, domain, path, category, userAgent, deviceID, clientName string) *connectionFlow {
	if t == nil {
		return nil
	}
	identifier := make([]byte, 9)
	if _, err := rand.Read(identifier); err != nil {
		identifier = []byte(strconv.FormatUint(t.sequence.Add(1), 10))
	}
	flow := &connectionFlow{
		id: hex.EncodeToString(identifier), started: time.Now(), cancel: cancel,
		clientIP: clientIP, method: method, host: host, domain: domain,
		path: truncateRunes(path, 256), category: category, userAgent: truncateRunes(userAgent, 160), deviceID: deviceID,
		clientName: truncateRunes(clientName, 128),
	}
	t.mu.Lock()
	t.items[flow.id] = flow
	t.mu.Unlock()
	return flow
}

func (t *connectionTracker) CancelDisallowedPlayers(policy *playerPolicy) int {
	if t == nil || policy == nil {
		return 0
	}
	t.mu.RLock()
	cancels := make([]context.CancelFunc, 0)
	for _, flow := range t.items {
		if flow != nil && !policy.AllowsClient(flow.clientName) && flow.cancel != nil {
			cancels = append(cancels, flow.cancel)
		}
	}
	t.mu.RUnlock()
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}

func (t *connectionTracker) Finish(flow *connectionFlow) {
	if t == nil || flow == nil {
		return
	}
	t.mu.Lock()
	delete(t.items, flow.id)
	t.mu.Unlock()
}

func (t *connectionTracker) Cancel(id string) bool {
	if t == nil || id == "" {
		return false
	}
	t.mu.RLock()
	flow := t.items[id]
	t.mu.RUnlock()
	if flow == nil || flow.cancel == nil {
		return false
	}
	flow.cancel()
	return true
}

func (t *connectionTracker) CancelMatchingStream(clientIP, upstreamHost string, itemIDs ...string) int {
	if t == nil || clientIP == "" || upstreamHost == "" || len(itemIDs) == 0 {
		return 0
	}
	wantIDs := make(map[string]struct{}, len(itemIDs))
	for _, id := range itemIDs {
		if id = strings.TrimSpace(id); id != "" {
			wantIDs[id] = struct{}{}
		}
	}
	if len(wantIDs) == 0 {
		return 0
	}
	normIP := normalizeTelemetryClientIP(clientIP)
	t.mu.RLock()
	cancels := make([]context.CancelFunc, 0, 4)
	for _, flow := range t.items {
		if normalizeTelemetryClientIP(flow.clientIP) != normIP || !strings.EqualFold(flow.host, upstreamHost) {
			continue
		}
		if extractedID, isStream, _ := extractEmbyItemIDFromPath(flow.path); isStream {
			if _, match := wantIDs[extractedID]; match && flow.cancel != nil {
				cancels = append(cancels, flow.cancel)
			}
		}
	}
	t.mu.RUnlock()
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}

func (t *connectionTracker) CancelAll() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	cancels := make([]context.CancelFunc, 0, len(t.items))
	for _, flow := range t.items {
		if flow != nil && flow.cancel != nil {
			cancels = append(cancels, flow.cancel)
		}
	}
	t.mu.RUnlock()
	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
}

func (t *connectionTracker) Snapshot() []connectionSnapshot {
	if t == nil {
		return []connectionSnapshot{}
	}
	now := time.Now()
	t.mu.RLock()
	result := make([]connectionSnapshot, 0, len(t.items))
	for _, item := range t.items {
		mediaTitle, mediaSubtitle := item.MediaInfo()
		result = append(result, connectionSnapshot{
			ID: item.id, StartedAt: item.started.Unix(), DurationMS: now.Sub(item.started).Milliseconds(),
			ClientIP: item.clientIP, Method: item.method, Host: item.host, Domain: item.domain,
			Path: item.path, Category: item.category, UserAgent: item.userAgent, ClientName: item.clientName,
			MediaTitle: mediaTitle, MediaSubtitle: mediaSubtitle,
			UploadBPS: item.uploadRate.Load(), DownloadBPS: item.downloadRate.Load(),
			UploadTotal: item.uploadTotal.Load(), DownloadTotal: item.downloadTotal.Load(),
		})
	}
	t.mu.RUnlock()
	sort.Slice(result, func(i, j int) bool {
		if result[i].DownloadBPS == result[j].DownloadBPS {
			return result[i].StartedAt < result[j].StartedAt
		}
		return result[i].DownloadBPS > result[j].DownloadBPS
	})
	return result
}

func (t *connectionTracker) ActiveTargets() []activeTargetTraffic {
	return summarizeActiveTargets(t.Snapshot())
}

func summarizeActiveTargets(items []connectionSnapshot) []activeTargetTraffic {
	byHost := make(map[string]*activeTargetTraffic, len(items))
	for _, item := range items {
		target := byHost[item.Host]
		if target == nil {
			target = &activeTargetTraffic{Host: item.Host, Domain: item.Domain}
			byHost[item.Host] = target
		}
		target.BytesIn += item.UploadTotal
		target.BytesOut += item.DownloadTotal
		target.Connections++
	}
	result := make([]activeTargetTraffic, 0, len(byHost))
	for _, target := range byHost {
		result = append(result, *target)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].BytesOut == result[j].BytesOut {
			return result[i].Host < result[j].Host
		}
		return result[i].BytesOut > result[j].BytesOut
	})
	return result
}

func (s *telemetryStore) EnrichConnectionLocations(ctx context.Context, items []connectionSnapshot) error {
	if len(items) == 0 {
		return nil
	}
	unique := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.ClientIP != "" {
			unique[item.ClientIP] = struct{}{}
		}
	}
	if len(unique) == 0 {
		return nil
	}
	arguments := make([]any, 0, len(unique))
	placeholders := make([]string, 0, len(unique))
	for ip := range unique {
		arguments = append(arguments, ip)
		placeholders = append(placeholders, "?")
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT ip,country,country_code,region FROM geo_ip_cache WHERE ip IN (`+strings.Join(placeholders, ",")+`)`, arguments...)
	if err != nil {
		return err
	}
	defer rows.Close()
	locations := make(map[string]string, len(unique))
	for rows.Next() {
		var ip, country, countryCode, region string
		if err := rows.Scan(&ip, &country, &countryCode, &region); err != nil {
			return err
		}
		if countryCode != "" {
			_, _, label, _ := geographyRegion(country, countryCode, region)
			locations[ip] = label
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for index := range items {
		items[index].Location = locations[items[index].ClientIP]
	}
	return nil
}

func (f *connectionFlow) AddUpload(value int64) {
	if f != nil && value > 0 {
		f.uploadTotal.Add(value)
	}
}

func (f *connectionFlow) AddDownload(value int64) {
	if f != nil && value > 0 {
		f.downloadTotal.Add(value)
	}
}

func truncateRunes(value string, limit int) string {
	characters := []rune(value)
	if len(characters) <= limit {
		return value
	}
	return string(characters[:limit])
}
