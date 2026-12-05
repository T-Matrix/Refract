package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

const (
	redirectModeProxy         = "proxy"
	redirectModeDirectMatched = "direct_matched"
	redirectModeDirectAll     = "direct_all"
)

func normalizeRedirectMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", redirectModeProxy:
		return redirectModeProxy, true
	case redirectModeDirectMatched:
		return redirectModeDirectMatched, true
	case redirectModeDirectAll:
		return redirectModeDirectAll, true
	default:
		return "", false
	}
}

func validateRedirectRules(raw string) ([]TargetPattern, string, error) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 4096 {
		return nil, "", errors.New("redirect_rules is too long (max 4096 bytes)")
	}
	if trimmed == "" {
		return nil, "", nil
	}
	patterns, err := parseTargetPatterns(trimmed)
	if err != nil {
		return nil, "", fmt.Errorf("invalid redirect_rules: %w", err)
	}
	return patterns, trimmed, nil
}

func matchTargetPatterns(patterns []TargetPattern, target *url.URL) bool {
	if target == nil || len(patterns) == 0 {
		return false
	}
	for _, p := range patterns {
		if p.Matches(target) {
			return true
		}
	}
	return false
}

// shouldPassthroughRedirect reports whether an upstream 3xx redirect to target
// should be forwarded directly to the client instead of being wrapped via signedDynamicURL.
func shouldPassthroughRedirect(mode string, patterns []TargetPattern, target, currentUpstream, defaultUpstream, publicBase *url.URL, allowPrivate bool) bool {
	normMode, ok := normalizeRedirectMode(mode)
	if !ok || normMode == redirectModeProxy || target == nil {
		return false
	}
	if (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" || target.User != nil {
		return false
	}
	// Never bypass the proxy for the active/default origin or public gateway origin itself.
	if currentUpstream != nil && sameOrigin(target, currentUpstream) {
		return false
	}
	if defaultUpstream != nil && sameOrigin(target, defaultUpstream) {
		return false
	}
	if publicBase != nil && sameOrigin(target, publicBase) {
		return false
	}
	host := normalizeHost(target.Hostname())
	if host == "localhost" || host == "host.docker.internal" {
		return false
	}
	if !allowPrivate {
		if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && isBlockedAddress(addr) {
			return false
		}
	}
	switch normMode {
	case redirectModeDirectMatched:
		return len(patterns) > 0 && matchTargetPatterns(patterns, target)
	case redirectModeDirectAll:
		return len(patterns) == 0 || !matchTargetPatterns(patterns, target)
	default:
		return false
	}
}
