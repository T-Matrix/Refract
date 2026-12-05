package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"
)

type playbackUserBanRecord struct {
	ID             string   `json:"id"`
	UserName       string   `json:"user_name"`
	UpstreamHost   string   `json:"upstream_host"`
	EmbyServerName string   `json:"emby_server_name,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	UserIDs        []string `json:"user_ids,omitempty"`
	DeviceIDs      []string `json:"device_ids,omitempty"`
	TokenHashes    []string `json:"token_hashes,omitempty"`
	CreatedAt      int64    `json:"created_at"`
	UpdatedAt      int64    `json:"updated_at"`
}

type compiledPlaybackUserBan struct {
	record      playbackUserBanRecord
	userIDSet   map[string]struct{}
	deviceIDSet map[string]struct{}
	tokenSet    map[string]struct{}
}

func normalizeBanUpstreamHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" {
		return "*"
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	} else if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	norm := normalizePlaybackHost("", s)
	if norm == "" {
		return "*"
	}
	return norm
}

func mergeBanStringLists(limit int, slices ...[]string) []string {
	if limit <= 0 {
		limit = 64
	}
	seen := make(map[string]struct{})
	var out []string
	for _, list := range slices {
		for _, item := range list {
			clean := strings.TrimSpace(item)
			if clean == "" {
				continue
			}
			key := strings.ToLower(clean)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, clean)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func compilePlaybackUserBans(records []playbackUserBanRecord) []compiledPlaybackUserBan {
	if len(records) == 0 {
		return nil
	}
	out := make([]compiledPlaybackUserBan, 0, len(records))
	for _, rec := range records {
		rec.UserName = truncateRunes(strings.TrimSpace(rec.UserName), 80)
		if rec.UserName == "" {
			continue
		}
		rec.UpstreamHost = normalizeBanUpstreamHost(rec.UpstreamHost)
		cb := compiledPlaybackUserBan{
			record:      rec,
			userIDSet:   make(map[string]struct{}, len(rec.UserIDs)),
			deviceIDSet: make(map[string]struct{}, len(rec.DeviceIDs)),
			tokenSet:    make(map[string]struct{}, len(rec.TokenHashes)),
		}
		for _, id := range rec.UserIDs {
			if clean := strings.ToLower(strings.TrimSpace(id)); clean != "" {
				cb.userIDSet[clean] = struct{}{}
			}
		}
		for _, dev := range rec.DeviceIDs {
			if clean := strings.ToLower(strings.TrimSpace(dev)); clean != "" {
				cb.deviceIDSet[clean] = struct{}{}
			}
		}
		for _, th := range rec.TokenHashes {
			if clean := strings.ToLower(strings.TrimSpace(th)); clean != "" {
				cb.tokenSet[clean] = struct{}{}
			}
		}
		out = append(out, cb)
	}
	return out
}

func (cb compiledPlaybackUserBan) matchesHost(upstreamHost string) bool {
	if cb.record.UpstreamHost == "*" || strings.TrimSpace(cb.record.UpstreamHost) == "" {
		return true
	}
	return samePlaybackHost(cb.record.UpstreamHost, upstreamHost)
}

func (cb compiledPlaybackUserBan) matchesIdentity(upstreamHost, userName, userID, tokenHash, deviceID string) bool {
	if !cb.matchesHost(upstreamHost) {
		return false
	}
	un := strings.TrimSpace(userName)
	if un != "" && strings.EqualFold(un, cb.record.UserName) {
		return true
	}
	if uid := strings.ToLower(strings.TrimSpace(userID)); uid != "" {
		if _, ok := cb.userIDSet[uid]; ok {
			return true
		}
	}
	if th := strings.ToLower(strings.TrimSpace(tokenHash)); th != "" {
		if _, ok := cb.tokenSet[th]; ok {
			return true
		}
	}
	if un == "" {
		if dev := strings.ToLower(strings.TrimSpace(deviceID)); dev != "" {
			if _, ok := cb.deviceIDSet[dev]; ok {
				return true
			}
		}
	}
	return false
}

func isEmbyAuthenticateByNamePath(p string) bool {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "/"))
	return lower == "/users/authenticatebyname" || strings.HasSuffix(lower, "/users/authenticatebyname")
}

func extractEmbyAuthenticateUsername(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err == nil && m != nil {
		for k, v := range m {
			if strings.EqualFold(strings.TrimSpace(k), "Username") || strings.EqualFold(strings.TrimSpace(k), "Name") {
				if s, ok := v.(string); ok {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	if values, err := url.ParseQuery(string(body)); err == nil && len(values) > 0 {
		for k, vals := range values {
			if (strings.EqualFold(strings.TrimSpace(k), "Username") || strings.EqualFold(strings.TrimSpace(k), "Name")) && len(vals) > 0 {
				if u := strings.TrimSpace(vals[0]); u != "" {
					return u
				}
			}
		}
	}
	return ""
}

func (p *playbackTracker) SetUserBans(records []playbackUserBanRecord) int {
	if p == nil {
		return 0
	}
	compiled := compilePlaybackUserBans(records)
	now := time.Now()
	var cancels []context.CancelFunc

	p.mu.Lock()
	prevHadBans := len(p.userBans) > 0
	p.userBans = compiled
	if prevHadBans {
		// Reconcile kicked cache so unbanned users can reconnect immediately instead of waiting 60s.
		clear(p.kicked)
	}
	if len(compiled) > 0 {
		for k, s := range p.sessions {
			if s == nil {
				continue
			}
			uName := s.userName
			if uName == "" {
				uName = p.resolveUserNameLocked(s.upstreamHost, s.userID, s.tokenHash, s.deviceID)
			}
			matched := false
			for _, cb := range compiled {
				if cb.matchesIdentity(s.upstreamHost, uName, s.userID, s.tokenHash, s.deviceID) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			s.stopped = true
			for fid, f := range s.flows {
				delete(p.flowSessions, fid)
				if f != nil && f.cancel != nil {
					cancels = append(cancels, f.cancel)
				}
			}
			clear(s.flows)
			p.kicked[k] = now.Add(playbackKickBlockTTL)
			delete(p.sessions, k)
		}
	}
	p.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

func (p *playbackTracker) CheckRequestUserBan(meta playbackRequestMeta, explicitUserName string) (bool, playbackUserBanRecord) {
	if p == nil {
		return false, playbackUserBanRecord{}
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.userBans) == 0 {
		return false, playbackUserBanRecord{}
	}
	effHost := strings.TrimSpace(meta.UpstreamHost)
	uid := strings.TrimSpace(meta.UserID)
	tokHash := strings.TrimSpace(meta.TokenHash)
	devID := strings.TrimSpace(meta.DeviceID)
	if resolvedHost, _, binding, ok := p.resolveStreamTargetLocked(meta, now); ok && resolvedHost != "" {
		effHost = resolvedHost
		if binding != nil {
			if devID == "" {
				devID = binding.deviceID
			}
			sameDevice := devID == "" || binding.deviceID == "" || devID == binding.deviceID
			if sameDevice {
				if uid == "" {
					uid = binding.userID
				}
				if tokHash == "" {
					tokHash = binding.tokenHash
				}
			}
		}
	}
	userName := strings.TrimSpace(explicitUserName)
	if userName == "" {
		userName = p.resolveUserNameLocked(effHost, uid, tokHash, devID)
	}
	for _, cb := range p.userBans {
		if cb.matchesIdentity(effHost, userName, uid, tokHash, devID) {
			return true, cb.record
		}
	}
	return false, playbackUserBanRecord{}
}

func (p *playbackTracker) isObservedUserBannedLocked(host, userName, userID, tokenHash, deviceID string) bool {
	if p == nil || len(p.userBans) == 0 {
		return false
	}
	for _, cb := range p.userBans {
		if cb.matchesIdentity(host, userName, userID, tokenHash, deviceID) {
			return true
		}
	}
	return false
}

func (p *playbackTracker) CollectUserIdentifiers(userName, upstreamHost string) (userIDs, deviceIDs, tokenHashes []string) {
	userName = strings.TrimSpace(userName)
	if p == nil || userName == "" {
		return nil, nil, nil
	}
	host := normalizeBanUpstreamHost(upstreamHost)
	hostMatches := func(candidateHost string) bool {
		if host == "*" {
			return true
		}
		return samePlaybackHost(host, candidateHost)
	}
	splitKey := func(k string) (string, string, bool) {
		idx := strings.IndexByte(k, '|')
		if idx <= 0 || idx+1 >= len(k) {
			return "", "", false
		}
		return k[:idx], k[idx+1:], true
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	for k, name := range p.usersByID {
		if !strings.EqualFold(name, userName) {
			continue
		}
		if h, id, ok := splitKey(k); ok && hostMatches(h) {
			userIDs = append(userIDs, id)
		}
	}
	for k, name := range p.usersByToken {
		if !strings.EqualFold(name, userName) {
			continue
		}
		if h, th, ok := splitKey(k); ok && hostMatches(h) {
			tokenHashes = append(tokenHashes, th)
		}
	}
	for k, name := range p.usersByDevice {
		if !strings.EqualFold(name, userName) {
			continue
		}
		if h, dev, ok := splitKey(k); ok && hostMatches(h) {
			deviceIDs = append(deviceIDs, dev)
		}
	}
	for _, s := range p.sessions {
		if s == nil || !hostMatches(s.upstreamHost) {
			continue
		}
		uName := s.userName
		if uName == "" {
			uName = p.resolveUserNameLocked(s.upstreamHost, s.userID, s.tokenHash, s.deviceID)
		}
		if !strings.EqualFold(uName, userName) {
			continue
		}
		if s.userID != "" {
			userIDs = append(userIDs, s.userID)
		}
		if s.deviceID != "" {
			deviceIDs = append(deviceIDs, s.deviceID)
		}
		if s.tokenHash != "" {
			tokenHashes = append(tokenHashes, s.tokenHash)
		}
	}
	return mergeBanStringLists(64, userIDs), mergeBanStringLists(64, deviceIDs), mergeBanStringLists(64, tokenHashes)
}

/* -------------------- SQLite Persistence -------------------- */

func scanPlaybackUserBan(scanner rowScanner) (playbackUserBanRecord, error) {
	var rec playbackUserBanRecord
	var userIDsJSON, deviceIDsJSON, tokenHashesJSON string
	err := scanner.Scan(
		&rec.ID, &rec.UserName, &rec.UpstreamHost, &rec.EmbyServerName, &rec.Reason,
		&userIDsJSON, &deviceIDsJSON, &tokenHashesJSON, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return playbackUserBanRecord{}, err
	}
	_ = json.Unmarshal([]byte(userIDsJSON), &rec.UserIDs)
	_ = json.Unmarshal([]byte(deviceIDsJSON), &rec.DeviceIDs)
	_ = json.Unmarshal([]byte(tokenHashesJSON), &rec.TokenHashes)
	rec.UserIDs = mergeBanStringLists(64, rec.UserIDs)
	rec.DeviceIDs = mergeBanStringLists(64, rec.DeviceIDs)
	rec.TokenHashes = mergeBanStringLists(64, rec.TokenHashes)
	return rec, nil
}

func (s *telemetryStore) ListPlaybackUserBans(ctx context.Context) ([]playbackUserBanRecord, error) {
	if s == nil || s.db == nil {
		return []playbackUserBanRecord{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_name, upstream_host, emby_server_name, reason,
		       user_ids_json, device_ids_json, token_hashes_json, created_at, updated_at
		FROM playback_user_bans
		ORDER BY updated_at DESC, user_name COLLATE NOCASE ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]playbackUserBanRecord, 0)
	for rows.Next() {
		rec, err := scanPlaybackUserBan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *telemetryStore) GetPlaybackUserBan(ctx context.Context, id string) (playbackUserBanRecord, error) {
	if s == nil || s.db == nil {
		return playbackUserBanRecord{}, sql.ErrNoRows
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_name, upstream_host, emby_server_name, reason,
		       user_ids_json, device_ids_json, token_hashes_json, created_at, updated_at
		FROM playback_user_bans
		WHERE id = ?`, strings.TrimSpace(id))
	return scanPlaybackUserBan(row)
}

func (s *telemetryStore) UpsertPlaybackUserBan(ctx context.Context, rec playbackUserBanRecord) (playbackUserBanRecord, error) {
	if s == nil || s.db == nil {
		return playbackUserBanRecord{}, errors.New("telemetry store unavailable")
	}
	userName := truncateRunes(strings.TrimSpace(rec.UserName), 80)
	if userName == "" {
		return playbackUserBanRecord{}, errors.New("Emby 用户名不能为空")
	}
	host := normalizeBanUpstreamHost(rec.UpstreamHost)
	serverName := truncateRunes(strings.TrimSpace(rec.EmbyServerName), 120)
	reason := truncateRunes(strings.TrimSpace(rec.Reason), 200)
	now := time.Now().Unix()

	// Check and update atomically inside a transaction to avoid TOCTOU race.
	tx, txErr := s.db.BeginTx(ctx, nil)
	if txErr != nil {
		return playbackUserBanRecord{}, txErr
	}
	defer func() { _ = tx.Rollback() }()

	existingRow := tx.QueryRowContext(ctx, `
		SELECT id, user_name, upstream_host, emby_server_name, reason,
		       user_ids_json, device_ids_json, token_hashes_json, created_at, updated_at
		FROM playback_user_bans
		WHERE LOWER(user_name) = LOWER(?) AND LOWER(upstream_host) = LOWER(?)`,
		userName, host)
	existing, err := scanPlaybackUserBan(existingRow)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return playbackUserBanRecord{}, err
	}

	userIDs := mergeBanStringLists(64, existing.UserIDs, rec.UserIDs)
	deviceIDs := mergeBanStringLists(64, existing.DeviceIDs, rec.DeviceIDs)
	tokenHashes := mergeBanStringLists(64, existing.TokenHashes, rec.TokenHashes)
	sort.Strings(userIDs)
	sort.Strings(deviceIDs)
	sort.Strings(tokenHashes)
	if userIDs == nil {
		userIDs = []string{}
	}
	if deviceIDs == nil {
		deviceIDs = []string{}
	}
	if tokenHashes == nil {
		tokenHashes = []string{}
	}
	uidJSON, _ := json.Marshal(userIDs)
	devJSON, _ := json.Marshal(deviceIDs)
	tokJSON, _ := json.Marshal(tokenHashes)

	targetID := existing.ID
	if err == nil && existing.ID != "" {
		if serverName == "" {
			serverName = existing.EmbyServerName
		}
		if reason == "" {
			reason = existing.Reason
		}
		_, updErr := tx.ExecContext(ctx, `
			UPDATE playback_user_bans
			SET user_name = ?, upstream_host = ?, emby_server_name = ?, reason = ?,
			    user_ids_json = ?, device_ids_json = ?, token_hashes_json = ?, updated_at = ?
			WHERE id = ?`,
			userName, host, serverName, reason, string(uidJSON), string(devJSON), string(tokJSON), now, existing.ID)
		if updErr != nil {
			return playbackUserBanRecord{}, updErr
		}
	} else {
		rawID, gErr := generateRandomHex(8)
		if gErr != nil {
			return playbackUserBanRecord{}, gErr
		}
		targetID = "ban_" + rawID
		_, insErr := tx.ExecContext(ctx, `
			INSERT INTO playback_user_bans(
				id, user_name, upstream_host, emby_server_name, reason,
				user_ids_json, device_ids_json, token_hashes_json, created_at, updated_at
			) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			targetID, userName, host, serverName, reason, string(uidJSON), string(devJSON), string(tokJSON), now, now)
		if insErr != nil {
			return playbackUserBanRecord{}, insErr
		}
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return playbackUserBanRecord{}, commitErr
	}
	return s.GetPlaybackUserBan(ctx, targetID)
}

func (s *telemetryStore) DeletePlaybackUserBan(ctx context.Context, id string) error {
	if s == nil || s.db == nil {
		return sql.ErrNoRows
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM playback_user_bans WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *telemetryStore) CollectHistoryDeviceIDsForUser(ctx context.Context, userName, upstreamHost string) []string {
	userName = strings.TrimSpace(userName)
	if s == nil || s.db == nil || userName == "" {
		return nil
	}
	host := normalizeBanUpstreamHost(upstreamHost)
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT session_key, upstream_host
		FROM watch_history
		WHERE LOWER(TRIM(user_name)) = LOWER(?)
		ORDER BY last_seen_at DESC
		LIMIT 200`, userName)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sessKey, rowHost string
		if rows.Scan(&sessKey, &rowHost) != nil {
			continue
		}
		if host != "*" && !samePlaybackHost(host, rowHost) {
			continue
		}
		parts := strings.Split(sessKey, "|")
		if len(parts) == 5 && parts[1] == playbackDeviceSessionKeyPrefix && parts[2] != "" {
			out = append(out, parts[2])
		} else if len(parts) == 4 && parts[0] == playbackDeviceSessionKeyPrefix && parts[1] != "" {
			out = append(out, parts[1])
		}
	}
	return mergeBanStringLists(64, out)
}

func (g *Gateway) reloadPlaybackUserBans(ctx context.Context) int {
	if g == nil || g.playback == nil || g.telemetry == nil {
		return 0
	}
	bans, err := g.telemetry.ListPlaybackUserBans(ctx)
	if err != nil {
		return 0
	}
	return g.playback.SetUserBans(bans)
}
