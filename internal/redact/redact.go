package redact

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const Placeholder = "[REDACTED]"

var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
	"api-key":             {},
	"x-auth-token":        {},
	"x-access-token":      {},
	"x-secret-key":        {},
	"x-client-secret":     {},
	"www-authenticate":    {},
	"proxy-authenticate":  {},
}

var sensitiveJSONKeys = map[string]struct{}{
	"token":         {},
	"secret":        {},
	"password":      {},
	"passwd":        {},
	"api_key":       {},
	"apikey":        {},
	"access_token":  {},
	"refresh_token": {},
	"client_secret": {},
	"private_key":   {},
	"authorization": {},
	"credential":    {},
	"secret_key":    {},
}

var (
	authSchemePattern = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	querySecretRegex  = regexp.MustCompile(`(?i)([?&](?:api_key|apikey|token|access_token|refresh_token|client_secret|password|secret)=)([^&\s"']+)`)
)

// String scrubs all explicit secret values as well as common inline Authorization
// schemes and sensitive query parameters from diagnostic strings.
func String(input string, secrets ...string) string {
	if input == "" {
		return ""
	}

	out := input

	// Sort secrets longest-first so composite values are replaced before substrings.
	cleaned := make([]string, 0, len(secrets))
	seen := make(map[string]struct{}, len(secrets))
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		cleaned = append(cleaned, s)
	}
	sort.Slice(cleaned, func(i, j int) bool {
		return len(cleaned[i]) > len(cleaned[j])
	})

	for _, secret := range cleaned {
		out = strings.ReplaceAll(out, secret, Placeholder)
	}

	out = authSchemePattern.ReplaceAllString(out, "$1 "+Placeholder)
	out = querySecretRegex.ReplaceAllString(out, "$1"+Placeholder)
	return out
}

// Headers returns a cloned http.Header with all sensitive headers replaced by [REDACTED]
// and any remaining header values scrubbed of explicit secret strings.
func Headers(h http.Header, secrets ...string) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for k, vals := range h {
		if _, sensitive := sensitiveHeaders[strings.ToLower(strings.TrimSpace(k))]; sensitive {
			out.Set(k, Placeholder)
			continue
		}
		cloned := make([]string, len(vals))
		for i, v := range vals {
			cloned[i] = String(v, secrets...)
		}
		for _, v := range cloned {
			out.Add(k, v)
		}
	}
	return out
}

// JSON scrubs sensitive JSON keys and embedded secret strings from a raw JSON payload.
// If raw is not valid JSON, it falls back to String redaction.
func JSON(raw []byte, secrets ...string) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return raw
	}

	var decoded any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return []byte(String(string(raw), secrets...))
	}

	scrubbed := JSONValue(decoded, secrets...)
	encoded, err := json.Marshal(scrubbed)
	if err != nil {
		return []byte(String(string(raw), secrets...))
	}
	return encoded
}

// JSONValue recursively traverses maps and slices, masking sensitive JSON keys
// and scrubbing secret substrings from arbitrary string fields.
func JSONValue(v any, secrets ...string) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for k, val := range typed {
			if isSensitiveKey(k) {
				if val == nil {
					out[k] = nil
				} else if strVal, ok := val.(string); ok && strVal == "" {
					out[k] = ""
				} else {
					out[k] = Placeholder
				}
				continue
			}
			out[k] = JSONValue(val, secrets...)
		}
		return out

	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = JSONValue(item, secrets...)
		}
		return out

	case string:
		return String(typed, secrets...)

	default:
		return v
	}
}

func isSensitiveKey(key string) bool {
	normalized := strings.ToLower(strings.TrimSpace(key))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	_, ok := sensitiveJSONKeys[normalized]
	return ok
}
