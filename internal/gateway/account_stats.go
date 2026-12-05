package gateway

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

type accountWatchStat struct {
	UserName           string `json:"user_name"`
	ActiveStreams      int    `json:"active_streams"`
	ActiveDevices      int    `json:"active_devices"`
	ActiveIPs          int    `json:"active_ips"`
	ActiveRegions      int    `json:"active_regions"`
	ActiveBytesBPS     int64  `json:"active_bps"`
	Sessions           int64  `json:"sessions"`
	UniqueDevices      int64  `json:"unique_devices"`
	UniqueIPs          int64  `json:"unique_ips"`
	BytesOut           int64  `json:"bytes_out"`
	WatchMinutes       int64  `json:"watch_minutes"`
	LastTitle          string `json:"last_title,omitempty"`
	LastClientName     string `json:"last_client_name,omitempty"`
	LastClientIP       string `json:"last_client_ip,omitempty"`
	LastLocation       string `json:"last_location,omitempty"`
	LastUpstreamHost   string `json:"last_upstream_host,omitempty"`
	LastEmbyServerName string `json:"last_emby_server_name,omitempty"`
	LastSeenAt         int64  `json:"last_seen_at"`
}

func (s *telemetryStore) AccountWatchStats(ctx context.Context, period, nodeID string, active []playbackSessionSnapshot, limit int) ([]accountWatchStat, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var sinceUnix int64
	now := time.Now()
	switch period {
	case "24h":
		sinceUnix = now.Add(-24 * time.Hour).Unix()
	case "7d":
		sinceUnix = now.Add(-7 * 24 * time.Hour).Unix()
	case "30d":
		sinceUnix = now.Add(-30 * 24 * time.Hour).Unix()
	}

	type agg struct {
		stat         accountWatchStat
		watchSec     int64
		devices      map[string]struct{}
		ips          map[string]struct{}
		actStreams   map[string]struct{}
		actDevices   map[string]struct{}
		actIPs       map[string]struct{}
		actRegions   map[string]struct{}
		lastSeenUnix int64
	}
	byUser := make(map[string]*agg)
	ensureUser := func(rawName string) *agg {
		clean := strings.TrimSpace(rawName)
		if clean == "" {
			return nil
		}
		key := strings.ToLower(clean)
		if cur := byUser[key]; cur != nil {
			return cur
		}
		a := &agg{
			stat:       accountWatchStat{UserName: clean},
			devices:    make(map[string]struct{}),
			ips:        make(map[string]struct{}),
			actStreams: make(map[string]struct{}),
			actDevices: make(map[string]struct{}),
			actIPs:     make(map[string]struct{}),
			actRegions: make(map[string]struct{}),
		}
		byUser[key] = a
		return a
	}

	if s != nil {
		where := []string{"TRIM(user_name) != ''", "last_seen_at >= ?"}
		args := []any{sinceUnix}
		if nodeID != "" && nodeID != "all" {
			where = append(where, "node_id = ?")
			args = append(args, nodeID)
		}
		rows, err := s.db.QueryContext(ctx, `
			SELECT user_name, session_key, client_ip, device_name, client_name, upstream_host, title, series_name,
			       season_number, episode_number, position_sec, duration_sec, bytes_out, started_at, last_seen_at
			FROM watch_history
			WHERE `+strings.Join(where, " AND ")+`
			ORDER BY last_seen_at DESC
			LIMIT 2000`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var uName, sessKey, ip, devName, cliName, upHost, title, series string
			var season, ep int
			var posSec, durSec, bytesOut, startedAt, lastSeen int64
			if err := rows.Scan(&uName, &sessKey, &ip, &devName, &cliName, &upHost, &title, &series, &season, &ep, &posSec, &durSec, &bytesOut, &startedAt, &lastSeen); err != nil {
				return nil, err
			}
			a := ensureUser(uName)
			if a == nil {
				continue
			}
			a.stat.Sessions++
			a.stat.BytesOut += max(0, bytesOut)
			watchSec := posSec
			if watchSec <= 0 && startedAt > 0 && lastSeen > startedAt {
				watchSec = min(lastSeen-startedAt, 4*3600)
			}
			if durSec > 0 && watchSec > durSec {
				watchSec = durSec
			}
			if watchSec > 0 {
				a.watchSec += watchSec
			}
			if ip = normalizeTelemetryClientIP(ip); ip != "" {
				a.ips[ip] = struct{}{}
			}
			devKey := extractDeviceIdentityFromSession(sessKey, devName, cliName, ip)
			if devKey != "" {
				a.devices[devKey] = struct{}{}
			}
			if lastSeen > a.lastSeenUnix {
				a.lastSeenUnix = lastSeen
				a.stat.LastSeenAt = lastSeen
				a.stat.LastTitle = formatDisplayTitleBrief(series, title, season, ep)
				a.stat.LastClientName = cliName
				a.stat.LastClientIP = ip
				a.stat.LastUpstreamHost = upHost
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	// Merge active live playback sessions & collect geo regions.
	locIPs := make([]playbackSessionSnapshot, 0, len(byUser)+len(active))
	for _, sb := range active {
		if nodeID != "" && nodeID != "all" && sb.NodeID != nodeID {
			continue
		}
		a := ensureUser(sb.UserName)
		if a == nil {
			continue
		}
		streamID := playbackLogicalStreamKey(sb.DeviceID, sb.ClientIP, sb.ClientName, sb.UpstreamHost, sb.ItemID)
		a.actStreams[streamID] = struct{}{}
		devID := strings.TrimSpace(sb.DeviceID)
		if devID == "" {
			devID = strings.TrimSpace(sb.DeviceName) + "|" + strings.TrimSpace(sb.ClientName)
		}
		if devID != "|" && devID != "" {
			normDev := strings.ToLower(devID)
			a.actDevices[normDev] = struct{}{}
			a.devices[normDev] = struct{}{}
		}
		if normIP := normalizeTelemetryClientIP(sb.ClientIP); normIP != "" {
			a.actIPs[normIP] = struct{}{}
			a.ips[normIP] = struct{}{}
		}
		if loc := strings.TrimSpace(sb.Location); loc != "" {
			a.actRegions[loc] = struct{}{}
		}
		a.stat.ActiveBytesBPS += sb.DownloadBPS
		if sb.LastSeenAt > a.lastSeenUnix {
			a.lastSeenUnix = sb.LastSeenAt
			a.stat.LastSeenAt = sb.LastSeenAt
			a.stat.LastTitle = formatDisplayTitleBrief(sb.SeriesName, sb.Title, sb.SeasonNumber, sb.EpisodeNumber)
			a.stat.LastClientName = sb.ClientName
			a.stat.LastClientIP = normalizeTelemetryClientIP(sb.ClientIP)
			a.stat.LastLocation = sb.Location
			if sb.UpstreamHost != "" {
				a.stat.LastUpstreamHost = sb.UpstreamHost
			}
		}
	}

	// Resolve geo location for any user's LastClientIP missing a label.
	if s != nil {
		for _, a := range byUser {
			if a.stat.LastClientIP != "" && a.stat.LastLocation == "" {
				locIPs = append(locIPs, playbackSessionSnapshot{ClientIP: a.stat.LastClientIP})
			}
		}
		if len(locIPs) > 0 {
			s.EnrichPlaybackLocations(ctx, locIPs, nil)
			locByIP := make(map[string]string, len(locIPs))
			for _, item := range locIPs {
				if item.Location != "" {
					locByIP[item.ClientIP] = item.Location
				}
			}
			for _, a := range byUser {
				if a.stat.LastLocation == "" && a.stat.LastClientIP != "" {
					a.stat.LastLocation = locByIP[a.stat.LastClientIP]
				}
			}
		}
	}

	out := make([]accountWatchStat, 0, len(byUser))
	for _, a := range byUser {
		a.stat.WatchMinutes = a.watchSec / 60
		a.stat.UniqueDevices = int64(len(a.devices))
		a.stat.UniqueIPs = int64(len(a.ips))
		a.stat.ActiveStreams = len(a.actStreams)
		a.stat.ActiveDevices = len(a.actDevices)
		a.stat.ActiveIPs = len(a.actIPs)
		a.stat.ActiveRegions = len(a.actRegions)
		out = append(out, a.stat)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].ActiveStreams > 0) != (out[j].ActiveStreams > 0) {
			return out[i].ActiveStreams > out[j].ActiveStreams
		}
		if out[i].BytesOut != out[j].BytesOut {
			return out[i].BytesOut > out[j].BytesOut
		}
		return out[i].LastSeenAt > out[j].LastSeenAt
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func extractDeviceIdentityFromSession(sessKey, devName, cliName, ip string) string {
	parts := strings.Split(sessKey, "|")
	for _, candidate := range parts {
		if candidate == playbackDeviceSessionKeyPrefix || candidate == "" || candidate == ip {
			continue
		}
		if len(parts) == 5 && candidate == parts[0] {
			continue // nodeID
		}
		if len(parts) >= 4 && candidate == parts[len(parts)-1] {
			continue // itemID
		}
		if len(parts) >= 4 && candidate == parts[len(parts)-2] {
			continue // host
		}
		return strings.ToLower(candidate)
	}
	if devName != "" || cliName != "" {
		return strings.ToLower(strings.TrimSpace(devName) + "|" + strings.TrimSpace(cliName))
	}
	return ""
}

func formatDisplayTitleBrief(series, title string, season, ep int) string {
	if series != "" && season > 0 && ep > 0 {
		return fmt.Sprintf("%s S%02dE%02d", series, season, ep)
	}
	if series != "" && title != "" {
		return series + " · " + title
	}
	if title != "" {
		return title
	}
	return series
}

func playbackLogicalStreamKey(deviceID, clientIP, clientName, upstreamHost, itemID string) string {
	id := strings.TrimSpace(deviceID)
	if id == "" {
		id = normalizeTelemetryClientIP(clientIP) + "|" + strings.ToLower(strings.TrimSpace(clientName))
	}
	return strings.ToLower(id) + "|" + strings.ToLower(strings.TrimSpace(upstreamHost)) + "|" + strings.TrimSpace(itemID)
}
