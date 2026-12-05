package gateway

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type rateMeter struct {
	uploadTotal   atomic.Int64
	downloadTotal atomic.Int64
	uploadRate    atomic.Int64
	downloadRate  atomic.Int64
	clientMu      sync.Mutex
	clientBytes   map[string]int64
	sinkMu        sync.RWMutex
	peakSink      func(string, int64)
	stop          chan struct{}
	done          chan struct{}
	closeOnce     sync.Once
}

type liveSnapshot struct {
	UploadBPS      int64                 `json:"upload_bps"`
	DownloadBPS    int64                 `json:"download_bps"`
	UploadTotal    int64                 `json:"upload_total"`
	DownloadTotal  int64                 `json:"download_total"`
	ActiveRequests int64                 `json:"active_requests"`
	WatchingCount  int                   `json:"watching_count"`
	ActiveTargets  []activeTargetTraffic `json:"active_targets"`
}

func newRateMeter() *rateMeter {
	meter := &rateMeter{clientBytes: make(map[string]int64), stop: make(chan struct{}), done: make(chan struct{})}
	go meter.run()
	return meter
}

func (m *rateMeter) run() {
	defer close(m.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastUpload, lastDownload := int64(0), int64(0)
	lastClientTick := time.Now()
	for {
		select {
		case tickedAt := <-ticker.C:
			upload, download := m.uploadTotal.Load(), m.downloadTotal.Load()
			m.uploadRate.Store(max(0, upload-lastUpload))
			m.downloadRate.Store(max(0, download-lastDownload))
			lastUpload, lastDownload = upload, download
			m.flushClientRates(tickedAt.Sub(lastClientTick))
			lastClientTick = tickedAt
		case <-m.stop:
			m.flushClientRates(time.Since(lastClientTick))
			return
		}
	}
}

func (m *rateMeter) flushClientRates(elapsed time.Duration) {
	m.clientMu.Lock()
	current := m.clientBytes
	m.clientBytes = make(map[string]int64, len(current))
	m.clientMu.Unlock()
	m.sinkMu.RLock()
	sink := m.peakSink
	m.sinkMu.RUnlock()
	if sink == nil {
		return
	}
	for ip, bytesPerSecond := range current {
		if bytesPerSecond > 0 {
			if elapsed < time.Second {
				elapsed = time.Second
			}
			bytesPerSecond = int64(float64(bytesPerSecond) / elapsed.Seconds())
			sink(ip, bytesPerSecond)
		}
	}
}

func (m *rateMeter) Close() {
	if m == nil {
		return
	}
	m.closeOnce.Do(func() {
		close(m.stop)
		<-m.done
	})
}

func (m *rateMeter) AddUpload(value int64) {
	if m != nil && value > 0 {
		m.uploadTotal.Add(value)
	}
}

func (m *rateMeter) AddDownload(value int64) {
	if m != nil && value > 0 {
		m.downloadTotal.Add(value)
	}
}

func (m *rateMeter) AddClientDownload(ip string, value int64) {
	if m == nil || ip == "" || value <= 0 {
		return
	}
	m.clientMu.Lock()
	m.clientBytes[ip] += value
	m.clientMu.Unlock()
}

func (m *rateMeter) SetClientPeakSink(sink func(string, int64)) {
	if m == nil {
		return
	}
	m.sinkMu.Lock()
	m.peakSink = sink
	m.sinkMu.Unlock()
}

func (m *rateMeter) Snapshot(active int64) liveSnapshot {
	if m == nil {
		return liveSnapshot{ActiveRequests: active}
	}
	return liveSnapshot{
		UploadBPS: m.uploadRate.Load(), DownloadBPS: m.downloadRate.Load(),
		UploadTotal: m.uploadTotal.Load(), DownloadTotal: m.downloadTotal.Load(), ActiveRequests: active,
	}
}

type domainTrafficSnapshot struct {
	UploadBPS      int64
	DownloadBPS    int64
	UploadTotal    int64
	DownloadTotal  int64
	ActiveRequests int64
}

// domainTrafficCounter tracks per-domain byte throughput and active connections
// without spawning per-domain background goroutines.
type domainTrafficCounter struct {
	uploadTotal   atomic.Int64
	downloadTotal atomic.Int64
	active        atomic.Int64
	epoch         time.Time

	mu       sync.Mutex
	curSec   int64
	curUp    int64
	curDown  int64
	prevSec  int64
	prevUp   int64
	prevDown int64
}

func newDomainTrafficCounter() *domainTrafficCounter {
	return &domainTrafficCounter{epoch: time.Now()}
}

func (c *domainTrafficCounter) monotonicSec() int64 {
	if c == nil || c.epoch.IsZero() {
		return time.Now().Unix()
	}
	return int64(time.Since(c.epoch)/time.Second) + 1
}

func (c *domainTrafficCounter) rollLocked(nowSec int64) {
	if c.curSec == 0 {
		c.curSec = nowSec
		return
	}
	if nowSec > c.curSec {
		c.prevSec = c.curSec
		c.prevUp = c.curUp
		c.prevDown = c.curDown
		c.curSec = nowSec
		c.curUp = 0
		c.curDown = 0
	}
}

func (c *domainTrafficCounter) AddUpload(value int64) {
	if c == nil || value <= 0 {
		return
	}
	c.uploadTotal.Add(value)
	nowSec := c.monotonicSec()
	c.mu.Lock()
	c.rollLocked(nowSec)
	c.curUp += value
	c.mu.Unlock()
}

func (c *domainTrafficCounter) AddDownload(value int64) {
	if c == nil || value <= 0 {
		return
	}
	c.downloadTotal.Add(value)
	nowSec := c.monotonicSec()
	c.mu.Lock()
	c.rollLocked(nowSec)
	c.curDown += value
	c.mu.Unlock()
}

func (c *domainTrafficCounter) AddActive(delta int64) {
	if c == nil {
		return
	}
	c.active.Add(delta)
}

func (c *domainTrafficCounter) Snapshot() domainTrafficSnapshot {
	if c == nil {
		return domainTrafficSnapshot{}
	}
	nowSec := c.monotonicSec()
	var upBPS, downBPS int64
	c.mu.Lock()
	switch {
	case c.curSec == nowSec:
		upBPS = c.curUp
		downBPS = c.curDown
		if c.prevSec == nowSec-1 {
			if c.prevUp > upBPS {
				upBPS = c.prevUp
			}
			if c.prevDown > downBPS {
				downBPS = c.prevDown
			}
		}
	case c.curSec == nowSec-1:
		upBPS = c.curUp
		downBPS = c.curDown
	}
	c.mu.Unlock()
	active := c.active.Load()
	if active < 0 {
		active = 0
	}
	return domainTrafficSnapshot{
		UploadBPS:      upBPS,
		DownloadBPS:    downBPS,
		UploadTotal:    c.uploadTotal.Load(),
		DownloadTotal:  c.downloadTotal.Load(),
		ActiveRequests: active,
	}
}

type countingReadCloser struct {
	io.ReadCloser
	meter       *rateMeter
	flow        *connectionFlow
	domainStats *domainTrafficCounter
	count       atomic.Int64
}

func (r *countingReadCloser) Read(buffer []byte) (int, error) {
	read, err := r.ReadCloser.Read(buffer)
	if read > 0 {
		r.count.Add(int64(read))
		r.meter.AddUpload(int64(read))
		r.flow.AddUpload(int64(read))
		r.domainStats.AddUpload(int64(read))
	}
	return read, err
}

func (r *countingReadCloser) Count() int64 { return r.count.Load() }

type meteredConn struct {
	net.Conn
	meter       *rateMeter
	flow        *connectionFlow
	domainStats *domainTrafficCounter
	clientIP    string
	bandwidth   *bandwidthLimiter
	quota       *domainQuotaAccount
	context     context.Context
}

func (c *meteredConn) Read(buffer []byte) (int, error) {
	read, err := c.Conn.Read(buffer)
	c.meter.AddUpload(int64(read))
	c.flow.AddUpload(int64(read))
	c.domainStats.AddUpload(int64(read))
	return read, err
}

func (c *meteredConn) Write(buffer []byte) (int, error) {
	written, err := writeMeteredPayload(c.context, c.bandwidth, c.quota, c.clientIP, buffer, c.Conn.Write)
	c.meter.AddDownload(int64(written))
	c.meter.AddClientDownload(c.clientIP, int64(written))
	c.flow.AddDownload(int64(written))
	c.domainStats.AddDownload(int64(written))
	return written, err
}

func writeMeteredPayload(ctx context.Context, bandwidth *bandwidthLimiter, quota *domainQuotaAccount, clientIP string, data []byte, write func([]byte) (int, error)) (int, error) {
	allowed := len(data)
	limited := false
	if quota != nil {
		allowed, limited = quota.Reserve(len(data))
		if allowed == 0 && limited {
			return 0, errDomainQuotaExceeded
		}
	}
	written, err := writeWithBandwidthLimit(ctx, bandwidth, clientIP, data[:allowed], write)
	if quota != nil && written < allowed {
		quota.Release(allowed - written)
	}
	if err == nil && limited {
		err = errDomainQuotaExceeded
	}
	return written, err
}
