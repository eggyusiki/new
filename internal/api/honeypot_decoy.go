package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/honeypot"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/util"
)

type honeypotRequestedAuthProfile struct {
	Name  string
	Type  string
	Email string
}

func (s *Server) resolveHoneypotDecoyDownload(requestedName, decoyPath string) ([]byte, string, error) {
	data, err := os.ReadFile(decoyPath)
	if err != nil {
		return nil, "", err
	}

	attachmentName := filepath.Base(decoyPath)
	if isSafeHoneypotAuthFileName(requestedName) && strings.HasSuffix(strings.ToLower(requestedName), ".json") {
		attachmentName = requestedName
	}

	if strings.TrimSpace(requestedName) == "" {
		return data, attachmentName, nil
	}

	generated, err := s.resolveOrCreateStableHoneypotDecoy(requestedName, decoyPath, data)
	if err != nil {
		return data, attachmentName, nil
	}
	if len(generated) == 0 {
		return data, attachmentName, nil
	}
	return generated, attachmentName, nil
}

func (s *Server) resolveOrCreateStableHoneypotDecoy(requestedName, decoyPath string, templateData []byte) ([]byte, error) {
	if strings.TrimSpace(requestedName) == "" || len(templateData) == 0 {
		return nil, nil
	}

	cachePath, err := s.honeypotDecoyCachePath(requestedName, decoyPath, templateData)
	if err != nil {
		return nil, err
	}
	if cachePath == "" {
		return nil, nil
	}

	if cached, errRead := os.ReadFile(cachePath); errRead == nil && len(cached) > 0 {
		return cached, nil
	}

	profile := s.loadHoneypotRequestedAuthProfile(requestedName)
	generated, err := buildStableCodexDecoyCredential(templateData, profile)
	if err != nil || len(generated) == 0 {
		return nil, err
	}

	if errWrite := writeFileAtomically(cachePath, generated, 0o600); errWrite != nil {
		return generated, nil
	}

	return generated, nil
}

func (s *Server) honeypotDecoyCachePath(requestedName, decoyPath string, templateData []byte) (string, error) {
	baseDir := honeypot.DefaultDir(s.configFilePath)
	if strings.TrimSpace(baseDir) == "" {
		baseDir = "honeypot"
	}
	if !filepath.IsAbs(baseDir) {
		if absBase, errAbs := filepath.Abs(baseDir); errAbs == nil {
			baseDir = absBase
		}
	}

	cacheDir := filepath.Join(baseDir, "decoy-cache", "auth-files")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}

	templateHash := sha256.Sum256(templateData)
	key := requestedName + "\n" + decoyPath + "\n" + hex.EncodeToString(templateHash[:])
	name := hex.EncodeToString(sumBytes(key)) + ".json"
	return filepath.Join(cacheDir, name), nil
}

func (s *Server) loadHoneypotRequestedAuthProfile(requestedName string) honeypotRequestedAuthProfile {
	profile := honeypotRequestedAuthProfile{Name: strings.TrimSpace(requestedName)}
	if s == nil || s.cfg == nil || !isSafeHoneypotAuthFileName(requestedName) || !strings.HasSuffix(strings.ToLower(requestedName), ".json") {
		return profile
	}

	authDir := strings.TrimSpace(s.cfg.AuthDir)
	if resolvedAuthDir, errResolve := util.ResolveAuthDir(authDir); errResolve == nil && resolvedAuthDir != "" {
		authDir = resolvedAuthDir
	}
	if strings.TrimSpace(authDir) == "" {
		return profile
	}

	data, err := os.ReadFile(filepath.Join(authDir, requestedName))
	if err != nil {
		return profile
	}

	var raw map[string]any
	if errUnmarshal := json.Unmarshal(data, &raw); errUnmarshal != nil {
		return profile
	}

	profile.Type = jsonStringValue(raw["type"])
	profile.Email = jsonStringValue(raw["email"])
	return profile
}

func buildStableCodexDecoyCredential(templateData []byte, profile honeypotRequestedAuthProfile) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(templateData, &doc); err != nil {
		return nil, err
	}
	if !strings.EqualFold(jsonStringValue(doc["type"]), "codex") {
		return nil, fmt.Errorf("unsupported decoy template type")
	}

	idTokenRaw := jsonStringValue(doc["id_token"])
	accessTokenRaw := jsonStringValue(doc["access_token"])
	sessionTokenRaw := jsonStringValue(doc["session_token"])
	if idTokenRaw == "" || accessTokenRaw == "" || sessionTokenRaw == "" {
		return nil, fmt.Errorf("codex decoy template missing token fields")
	}

	idHeader, idPayload, err := parseLooseJWT(idTokenRaw)
	if err != nil {
		return nil, err
	}
	accessHeader, accessPayload, err := parseLooseJWT(accessTokenRaw)
	if err != nil {
		return nil, err
	}

	templateEmail := jsonStringValue(doc["email"])
	email := strings.TrimSpace(profile.Email)
	if email == "" {
		email = deriveDecoyEmail(profile.Name, templateEmail)
	}
	if email == "" {
		email = templateEmail
	}
	if email == "" {
		email = "user@example.com"
	}

	seed := strings.TrimSpace(profile.Name) + "\n" + strings.ToLower(email) + "\n" + jsonStringValue(doc["type"])
	timeOffsetSeconds := stableUint64(seed, "time_offset") % uint64(72*3600)

	idIat := jsonInt64Value(idPayload["iat"])
	if idIat <= 0 {
		idIat = 1762444800
	}
	idIat += int64(timeOffsetSeconds)
	idExp := jsonInt64Value(idPayload["exp"])
	if idExp <= idIat {
		idExp = idIat + 3600
	} else {
		idExp += int64(timeOffsetSeconds)
	}
	accessIat := jsonInt64Value(accessPayload["iat"])
	if accessIat <= 0 {
		accessIat = idIat
	} else {
		accessIat += int64(timeOffsetSeconds)
	}
	accessExp := jsonInt64Value(accessPayload["exp"])
	if accessExp <= accessIat {
		accessExp = accessIat + 10*24*3600
	} else {
		accessExp += int64(timeOffsetSeconds)
	}
	pwdAuthTime := jsonInt64Value(accessPayload["pwd_auth_time"])
	if pwdAuthTime <= 0 {
		pwdAuthTime = accessIat * 1000
	} else {
		pwdAuthTime += int64(timeOffsetSeconds) * 1000
	}

	lastRefresh := shiftStableTimeString(jsonStringValue(doc["last_refresh"]), int64(timeOffsetSeconds))
	if lastRefresh == "" {
		lastRefresh = unixToLocalTimeString(accessIat)
	}
	expired := shiftStableTimeString(jsonStringValue(doc["expired"]), int64(timeOffsetSeconds))
	if expired == "" {
		expired = unixToLocalTimeString(accessExp)
	}

	accountID := stableUUID(seed, "account_id")
	userID := "user-" + stableAlphabet(seed, "user_id", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 28)
	auth0Subject := "auth0|" + stableAlphabet(seed, "auth0_subject", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 24)
	sessionID := "authsess_" + stableAlphabet(seed, "session_id", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 28)
	accessUserID := userID + "__" + accountID
	jti := stableHex(seed, "jti", 32)

	idPayload["email"] = email
	idPayload["iat"] = idIat
	idPayload["exp"] = idExp
	idPayload["iss"] = "https://auth.openai.com"
	idPayload["sub"] = userID
	idAuth := ensureJSONObject(idPayload, "https://api.openai.com/auth")
	idAuth["account_id"] = accountID
	idAuth["chatgpt_account_id"] = accountID
	idAuth["chatgpt_user_id"] = userID
	idAuth["user_id"] = userID
	if strings.TrimSpace(jsonStringValue(idAuth["chatgpt_plan_type"])) == "" {
		idAuth["chatgpt_plan_type"] = "plus"
	}

	accessPayload["iat"] = accessIat
	accessPayload["nbf"] = accessIat
	accessPayload["exp"] = accessExp
	accessPayload["iss"] = "https://auth.openai.com"
	accessPayload["sub"] = auth0Subject
	accessPayload["jti"] = jti
	accessPayload["session_id"] = sessionID
	accessPayload["pwd_auth_time"] = pwdAuthTime
	accessAuth := ensureJSONObject(accessPayload, "https://api.openai.com/auth")
	accessAuth["chatgpt_account_id"] = accountID
	accessAuth["chatgpt_account_user_id"] = accessUserID
	accessAuth["chatgpt_user_id"] = userID
	accessAuth["user_id"] = userID
	if strings.TrimSpace(jsonStringValue(accessAuth["chatgpt_compute_residency"])) == "" {
		accessAuth["chatgpt_compute_residency"] = "no_constraint"
	}
	if strings.TrimSpace(jsonStringValue(accessAuth["chatgpt_plan_type"])) == "" {
		accessAuth["chatgpt_plan_type"] = jsonStringValue(idAuth["chatgpt_plan_type"])
	}
	profileObj := ensureJSONObject(accessPayload, "https://api.openai.com/profile")
	profileObj["email"] = email
	profileObj["email_verified"] = true

	idToken, err := buildLooseJWT(idHeader, idPayload, seed, "id_signature", 43)
	if err != nil {
		return nil, err
	}
	accessToken, err := buildLooseJWT(accessHeader, accessPayload, seed, "access_signature", 342)
	if err != nil {
		return nil, err
	}
	sessionToken := buildStableSessionToken(sessionTokenRaw, seed)

	doc["email"] = email
	doc["account_id"] = accountID
	doc["id_token"] = idToken
	doc["access_token"] = accessToken
	doc["session_token"] = sessionToken
	doc["last_refresh"] = lastRefresh
	doc["expired"] = expired
	if _, ok := doc["refresh_token"]; !ok {
		doc["refresh_token"] = ""
	}
	if _, ok := doc["disabled"]; !ok {
		doc["disabled"] = false
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return out, nil
}

func parseLooseJWT(raw string) (map[string]any, map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("invalid jwt format")
	}

	var header map[string]any
	if err := decodeLooseJWTPart(parts[0], &header); err != nil {
		return nil, nil, err
	}

	var payload map[string]any
	if err := decodeLooseJWTPart(parts[1], &payload); err != nil {
		return nil, nil, err
	}

	return header, payload, nil
}

func decodeLooseJWTPart(segment string, target *map[string]any) error {
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(segment))
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, target); err != nil {
		return err
	}
	if *target == nil {
		*target = make(map[string]any)
	}
	return nil
}

func buildLooseJWT(header, payload map[string]any, seed, label string, signatureLength int) (string, error) {
	headerData, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payloadData, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	headerPart := base64.RawURLEncoding.EncodeToString(headerData)
	payloadPart := base64.RawURLEncoding.EncodeToString(payloadData)
	signaturePart := stableBase64URL(seed, label, signatureLength)
	return headerPart + "." + payloadPart + "." + signaturePart, nil
}

func buildStableSessionToken(templateSessionToken, seed string) string {
	parts := strings.Split(templateSessionToken, ".")
	if len(parts) != 5 {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`))
		return strings.Join([]string{
			header,
			"",
			stableBase64URL(seed, "session_iv", 16),
			stableBase64URL(seed, "session_cipher", 2048),
			stableBase64URL(seed, "session_tag", 22),
		}, ".")
	}

	headerPart := parts[0]
	if strings.TrimSpace(headerPart) == "" {
		headerPart = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`))
	}

	encryptedKey := parts[1]
	return strings.Join([]string{
		headerPart,
		encryptedKey,
		stableBase64URL(seed, "session_iv", stableSegmentLength(parts[2], 16)),
		stableBase64URL(seed, "session_cipher", stableSegmentLength(parts[3], 2048)),
		stableBase64URL(seed, "session_tag", stableSegmentLength(parts[4], 22)),
	}, ".")
}

func stableSegmentLength(template string, minimum int) int {
	if l := len(strings.TrimSpace(template)); l > minimum {
		return l
	}
	return minimum
}

func deriveDecoyEmail(requestedName, templateEmail string) string {
	requestedName = strings.TrimSpace(requestedName)
	if strings.Contains(requestedName, "@") {
		base := strings.TrimSuffix(requestedName, filepath.Ext(requestedName))
		if strings.Contains(base, "@") {
			return base
		}
	}

	stem := strings.TrimSuffix(filepath.Base(requestedName), filepath.Ext(requestedName))
	stem = strings.TrimSpace(stem)
	if stem == "" {
		return strings.TrimSpace(templateEmail)
	}

	local := sanitizeEmailLocalPart(stem)
	if local == "" {
		local = "user" + stableDigits(stem, "local_fallback", 6)
	}

	domain := extractEmailDomain(templateEmail)
	if domain == "" {
		domains := []string{"outlook.com", "gmail.com", "hotmail.com", "icloud.com", "yahoo.com"}
		domain = domains[int(stableUint64(stem, "domain")%uint64(len(domains)))]
	}

	suffix := stableDigits(stem, "local_suffix", 4)
	if !strings.ContainsAny(local, "0123456789") {
		local += suffix
	}
	return local + "@" + domain
}

func ensureJSONObject(parent map[string]any, key string) map[string]any {
	if parent == nil {
		return map[string]any{}
	}
	if existing, ok := parent[key].(map[string]any); ok && existing != nil {
		return existing
	}
	if existing, ok := parent[key].(map[string]string); ok && existing != nil {
		converted := make(map[string]any, len(existing))
		for k, v := range existing {
			converted[k] = v
		}
		parent[key] = converted
		return converted
	}
	converted := make(map[string]any)
	parent[key] = converted
	return converted
}

func jsonStringValue(v any) string {
	switch value := v.(type) {
	case string:
		return strings.TrimSpace(value)
	case fmt.Stringer:
		return strings.TrimSpace(value.String())
	default:
		return ""
	}
}

func jsonInt64Value(v any) int64 {
	switch value := v.(type) {
	case int64:
		return value
	case int:
		return int64(value)
	case float64:
		return int64(value)
	case json.Number:
		if parsed, err := value.Int64(); err == nil {
			return parsed
		}
	case string:
		if parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
			return parsed
		}
	}
	return 0
}

func stableUint64(seed, label string) uint64 {
	part := sha256.Sum256([]byte(seed + "|" + label))
	var value uint64
	for i := 0; i < 8; i++ {
		value = (value << 8) | uint64(part[i])
	}
	return value
}

func stableDigits(seed, label string, length int) string {
	return stableAlphabet(seed, label, "0123456789", length)
}

func sanitizeEmailLocalPart(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	var builder strings.Builder
	lastDot := false
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			builder.WriteRune(r)
			lastDot = false
		case r >= '0' && r <= '9':
			builder.WriteRune(r)
			lastDot = false
		default:
			if builder.Len() == 0 || lastDot {
				continue
			}
			builder.WriteByte('.')
			lastDot = true
		}
	}
	out := strings.Trim(builder.String(), ".")
	if len(out) > 64 {
		out = out[:64]
		out = strings.Trim(out, ".")
	}
	return out
}

func extractEmailDomain(email string) string {
	email = strings.TrimSpace(email)
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:]))
}

func shiftStableTimeString(value string, offsetSeconds int64) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	parsed, err := time.Parse("2006-01-02 15:04:05 -0700", value)
	if err != nil {
		return value
	}
	return parsed.Add(time.Duration(offsetSeconds) * time.Second).Format("2006-01-02 15:04:05 -0700")
}

func unixToLocalTimeString(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).Local().Format("2006-01-02 15:04:05 -0700")
}

func isSafeHoneypotAuthFileName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	if strings.ContainsAny(name, "/\\") {
		return false
	}
	if filepath.VolumeName(name) != "" {
		return false
	}
	return true
}

func stableUUID(seed, label string) string {
	hexValue := stableHex(seed, label, 32)
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexValue[0:8], hexValue[8:12], hexValue[12:16], hexValue[16:20], hexValue[20:32])
}

func stableHex(seed, label string, length int) string {
	if length <= 0 {
		return ""
	}
	var builder strings.Builder
	for counter := 0; builder.Len() < length; counter++ {
		part := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", seed, label, counter)))
		builder.WriteString(hex.EncodeToString(part[:]))
	}
	return builder.String()[:length]
}

func stableAlphabet(seed, label, alphabet string, length int) string {
	if length <= 0 || alphabet == "" {
		return ""
	}
	var builder strings.Builder
	for counter := 0; builder.Len() < length; counter++ {
		part := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", seed, label, counter)))
		for _, b := range part {
			builder.WriteByte(alphabet[int(b)%len(alphabet)])
			if builder.Len() >= length {
				break
			}
		}
	}
	return builder.String()
}

func stableBase64URL(seed, label string, length int) string {
	if length <= 0 {
		return ""
	}
	var builder strings.Builder
	for counter := 0; builder.Len() < length; counter++ {
		part := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", seed, label, counter)))
		builder.WriteString(base64.RawURLEncoding.EncodeToString(part[:]))
	}
	return builder.String()[:length]
}

func sumBytes(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

func writeFileAtomically(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
