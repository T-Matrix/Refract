package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// AgentHTTP3Server serves HTTP/3 over QUIC on the agent's TLS listen port
// and attaches Alt-Svc response headers to TCP HTTPS responses.
type AgentHTTP3Server struct {
	srv       *http3.Server
	pc        net.PacketConn
	port      int
	active    atomic.Bool
	closeOnce sync.Once
}

// StartAgentHTTP3 binds UDP on addr and serves HTTP/3 requests using a clone of tlsCfg.
func StartAgentHTTP3(addr string, tlsCfg *tls.Config, handler http.Handler) (*AgentHTTP3Server, error) {
	if tlsCfg == nil {
		return nil, fmt.Errorf("HTTP/3 requires a non-nil TLS config")
	}
	cloned := tlsCfg.Clone()
	cloned.MinVersion = tls.VersionTLS12
	h3TLS := http3.ConfigureTLSConfig(cloned)

	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("bind UDP %s for HTTP/3: %w", addr, err)
	}
	port := 0
	if udpAddr, ok := pc.LocalAddr().(*net.UDPAddr); ok {
		port = udpAddr.Port
	}
	srv := &http3.Server{
		Addr:           pc.LocalAddr().String(),
		Port:           port,
		Handler:        handler,
		TLSConfig:      h3TLS,
		QUICConfig:     &quic.Config{MaxIdleTimeout: 120 * time.Second},
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	s := &AgentHTTP3Server{srv: srv, pc: pc, port: port}
	s.active.Store(true)
	go func() {
		defer s.active.Store(false)
		_ = srv.Serve(pc)
	}()
	return s, nil
}

// WrapHandler attaches Alt-Svc discovery headers on HTTP/1.1 & HTTP/2 responses
// so modern browsers and QUIC-capable players upgrade seamlessly to HTTP/3.
func (s *AgentHTTP3Server) WrapHandler(next http.Handler) http.Handler {
	if s == nil || s.srv == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 3 && s.active.Load() {
			if err := s.srv.SetQUICHeaders(w.Header()); err != nil && s.port > 0 {
				w.Header().Add("Alt-Svc", fmt.Sprintf("h3=\":%d\"; ma=2592000", s.port))
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Shutdown gracefully drains HTTP/3 streams and disables Alt-Svc advertisement.
func (s *AgentHTTP3Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.active.Store(false)
	var err error
	s.closeOnce.Do(func() {
		if s.srv != nil {
			err = s.srv.Shutdown(ctx)
		}
		if s.pc != nil {
			_ = s.pc.Close()
		}
	})
	return err
}

// Close shuts down the HTTP/3 server and releases its UDP socket.
func (s *AgentHTTP3Server) Close() error {
	if s == nil {
		return nil
	}
	s.active.Store(false)
	var err error
	s.closeOnce.Do(func() {
		if s.srv != nil {
			err = s.srv.Close()
		}
		if s.pc != nil {
			_ = s.pc.Close()
		}
	})
	return err
}
