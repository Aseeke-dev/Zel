package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"zel/internal/gateway"
	"zel/internal/netguard"
	"zel/internal/redact"
)

const MaxUpstreamResponseBytes int64 = 5 << 20

var placeholderRegex = regexp.MustCompile(`\{([^{}]+)\}`)

var forbiddenRequestHeaders = map[string]struct{}{
	"host": {}, "content-length": {}, "transfer-encoding": {}, "connection": {},
	"keep-alive": {}, "proxy-authenticate": {}, "proxy-authorization": {}, "te": {},
	"trailer": {}, "upgrade": {}, "proxy-connection": {},
}

var strippedResponseHeaders = map[string]struct{}{
	"set-cookie": {}, "www-authenticate": {}, "proxy-authenticate": {}, "server": {},
	"x-powered-by": {}, "x-aspnet-version": {}, "authorization": {},
}

func IsIdempotentMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

type Adapter struct {
	httpClient   *http.Client
	authInjector *gateway.AuthInjector
	validateURL  func(ctx context.Context, rawURL string) error
}

func NewAdapter(authInjector *gateway.AuthInjector) *Adapter {
	if authInjector == nil {
		authInjector = gateway.NewAuthInjector()
	}
	return &Adapter{
		httpClient:   netguard.NewSafeHTTPClient(netguard.Options{}, 0),
		authInjector: authInjector,
		validateURL: func(ctx context.Context, rawURL string) error {
			_, err := netguard.ValidateOutboundURL(ctx, rawURL, netguard.Options{})
			return err
		},
	}
}

func NewAdapterWithClient(client *http.Client, authInjector *gateway.AuthInjector, validateFn func(context.Context, string) error) *Adapter {
	a := NewAdapter(authInjector)
	if client != nil {
		a.httpClient = client
	}
	if validateFn != nil {
		a.validateURL = validateFn
	}
	return a
}

type restParamSpec struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
}

type restMapping struct {
	Method                 string          `json:"method"`
	Path                   string          `json:"path"`
	Parameters             []restParamSpec `json:"parameters"`
	RequestBodyContentType string          `json:"request_body_content_type"`
}

func (a *Adapter) Execute(ctx context.Context, inv gateway.Invocation) (gateway.AdapterResult, error) {
	mapping, err := decodeRESTMapping(inv.Capability.ExecutionMapping)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: %v", gateway.ErrInvalidInput, err)
	}
	method := strings.ToUpper(strings.TrimSpace(mapping.Method))
	if method == "" {
		method = http.MethodGet
	}
	args := cloneArgs(inv.Arguments)
	consumed := make(map[string]bool)
	declared := make(map[string]restParamSpec, len(mapping.Parameters))
	for _, p := range mapping.Parameters {
		declared[p.Name] = p
	}

	resolvedPath, err := substitutePathPlaceholders(mapping.Path, declared, args, consumed)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: %v", gateway.ErrInvalidInput, err)
	}
	fullURL, err := joinBaseAndPath(inv.Connection.BaseURL, resolvedPath)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: %v", gateway.ErrInvalidInput, err)
	}
	parsedURL, err := url.Parse(fullURL)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: invalid target url: %v", gateway.ErrInvalidInput, err)
	}

	queryValues := parsedURL.Query()
	for _, p := range mapping.Parameters {
		if strings.ToLower(strings.TrimSpace(p.In)) != "query" {
			continue
		}
		val, exists := args[p.Name]
		if !exists || val == nil {
			if p.Required {
				return gateway.AdapterResult{}, fmt.Errorf("%w: missing required query parameter %q", gateway.ErrInvalidInput, p.Name)
			}
			continue
		}
		consumed[p.Name] = true
		appendQueryParam(queryValues, p.Name, val)
	}
	parsedURL.RawQuery = queryValues.Encode()
	finalURL := parsedURL.String()
	if err := a.validateURL(ctx, finalURL); err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: destination rejected by network guard: %v", gateway.ErrInvalidInput, err)
	}

	extraHeaders := make(http.Header)
	for _, p := range mapping.Parameters {
		if strings.ToLower(strings.TrimSpace(p.In)) != "header" {
			continue
		}
		headerKey := strings.TrimSpace(p.Name)
		if _, forbidden := forbiddenRequestHeaders[strings.ToLower(headerKey)]; forbidden {
			return gateway.AdapterResult{}, fmt.Errorf("%w: header parameter %q is forbidden", gateway.ErrInvalidInput, headerKey)
		}
		val, exists := args[p.Name]
		if !exists || val == nil {
			if p.Required {
				return gateway.AdapterResult{}, fmt.Errorf("%w: missing required header parameter %q", gateway.ErrInvalidInput, headerKey)
			}
			continue
		}
		consumed[p.Name] = true
		strVal, err := scalarToString(val)
		if err != nil {
			return gateway.AdapterResult{}, fmt.Errorf("%w: header parameter %q: %v", gateway.ErrInvalidInput, p.Name, err)
		}
		if strings.ContainsAny(strVal, "\r\n") {
			return gateway.AdapterResult{}, fmt.Errorf("%w: header parameter %q contains illegal newline characters", gateway.ErrInvalidInput, p.Name)
		}
		extraHeaders.Set(headerKey, strVal)
	}

	bodyArgs := make(map[string]any)
	for k, v := range args {
		if !consumed[k] {
			bodyArgs[k] = v
		}
	}
	var bodyReader io.Reader
	hasBody := false
	if carriesJSONBody(method, mapping.RequestBodyContentType, len(bodyArgs)) {
		rawBody, err := json.Marshal(bodyArgs)
		if err != nil {
			return gateway.AdapterResult{}, fmt.Errorf("%w: marshal json request body: %v", gateway.ErrInvalidInput, err)
		}
		bodyReader = bytes.NewReader(rawBody)
		hasBody = true
	}

	_ = IsIdempotentMethod(method)
	req, err := http.NewRequestWithContext(ctx, method, finalURL, bodyReader)
	if err != nil {
		return gateway.AdapterResult{}, fmt.Errorf("%w: construct upstream http request: %v", gateway.ErrInvalidInput, err)
	}
	for k, vals := range extraHeaders {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9, */*;q=0.8")
	if hasBody {
		ct := strings.TrimSpace(mapping.RequestBodyContentType)
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	if inv.RequestID != "" {
		req.Header.Set("X-Request-Id", inv.RequestID)
	}
	if inv.ExecutionID != "" {
		req.Header.Set("X-Zel-Execution-Id", inv.ExecutionID)
	}

	activeSecrets := append([]string(nil), inv.ActiveSecrets...)
	if a.authInjector != nil {
		injected, injErr := a.authInjector.InjectRequest(ctx, req, inv.Connection, inv.Credential)
		activeSecrets = append(activeSecrets, injected...)
		if injErr != nil {
			return gateway.AdapterResult{}, &gateway.AdapterError{Code: "auth_injection_failed", Message: redact.String(injErr.Error(), activeSecrets...), Err: injErr}
		}
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		timedOut := errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded)
		code := "upstream_request_failed"
		if timedOut {
			code = "upstream_timeout"
		}
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: code, Message: redact.String(err.Error(), activeSecrets...), TimedOut: timedOut, Err: err}
	}
	defer resp.Body.Close()

	limitedBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxUpstreamResponseBytes+1))
	if err != nil {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_read_failed", Message: redact.String(err.Error(), activeSecrets...), UpstreamStatusCode: &resp.StatusCode, Err: err}
	}
	if int64(len(limitedBytes)) > MaxUpstreamResponseBytes {
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_response_too_large", Message: fmt.Sprintf("upstream response exceeded %d bytes limit", MaxUpstreamResponseBytes), UpstreamStatusCode: &resp.StatusCode}
	}
	statusCode := resp.StatusCode
	safeHeaders := sanitizeResponseHeaders(resp.Header, activeSecrets...)
	if statusCode >= 400 {
		scrubbed := redact.String(string(redact.JSON(limitedBytes, activeSecrets...)), activeSecrets...)
		if len(scrubbed) > 1024 {
			scrubbed = scrubbed[:1024] + "...(truncated)"
		}
		msg := fmt.Sprintf("upstream returned HTTP %d", statusCode)
		if strings.TrimSpace(scrubbed) != "" {
			msg += ": " + scrubbed
		}
		return gateway.AdapterResult{}, &gateway.AdapterError{Code: "upstream_http_error", Message: msg, UpstreamStatusCode: &statusCode}
	}
	return gateway.AdapterResult{
		Output:             normalizeResponseBody(limitedBytes, resp.Header.Get("Content-Type"), activeSecrets...),
		UpstreamStatusCode: &statusCode,
		Metadata:           map[string]any{"headers": safeHeaders},
	}, nil
}

func decodeRESTMapping(raw any) (restMapping, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return restMapping{}, fmt.Errorf("encode execution_mapping: %w", err)
	}
	var m restMapping
	if err := json.Unmarshal(b, &m); err != nil {
		return restMapping{}, fmt.Errorf("decode rest execution_mapping: %w", err)
	}
	if strings.TrimSpace(m.Path) == "" {
		m.Path = "/"
	}
	return m, nil
}

func substitutePathPlaceholders(pathTemplate string, declared map[string]restParamSpec, args map[string]any, consumed map[string]bool) (string, error) {
	matches := placeholderRegex.FindAllStringSubmatch(pathTemplate, -1)
	seen := make(map[string]struct{}, len(matches))
	resolved := pathTemplate
	for _, m := range matches {
		name := strings.TrimSpace(m[1])
		seen[name] = struct{}{}
		val, exists := args[name]
		if !exists || val == nil {
			return "", fmt.Errorf("missing required path parameter %q", name)
		}
		consumed[name] = true
		strVal, err := scalarToString(val)
		if err != nil {
			return "", fmt.Errorf("path parameter %q: %w", name, err)
		}
		if err := validateSafePathSegment(name, strVal); err != nil {
			return "", err
		}
		resolved = strings.ReplaceAll(resolved, "{"+m[1]+"}", url.PathEscape(strVal))
	}
	for name, spec := range declared {
		if strings.ToLower(strings.TrimSpace(spec.In)) != "path" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		val, exists := args[name]
		if !exists || val == nil {
			if spec.Required {
				return "", fmt.Errorf("missing required path parameter %q", name)
			}
			continue
		}
		consumed[name] = true
		strVal, err := scalarToString(val)
		if err != nil {
			return "", fmt.Errorf("path parameter %q: %w", name, err)
		}
		if err := validateSafePathSegment(name, strVal); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

func validateSafePathSegment(paramName, rawVal string) error {
	if rawVal == "" {
		return fmt.Errorf("path parameter %q must not be empty", paramName)
	}
	check := func(s string) bool {
		lower := strings.ToLower(s)
		return strings.Contains(s, "/") || strings.Contains(s, `\`) || strings.Contains(s, "\x00") ||
			s == "." || s == ".." || strings.Contains(s, "../") || strings.Contains(s, "/..") ||
			strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%2e%2e")
	}
	if check(rawVal) {
		return fmt.Errorf("path parameter %q contains forbidden path traversal characters", paramName)
	}
	if unescaped, err := url.PathUnescape(rawVal); err == nil && check(unescaped) {
		return fmt.Errorf("path parameter %q contains encoded path traversal characters", paramName)
	}
	return nil
}

func joinBaseAndPath(baseURL, relPath string) (string, error) {
	base := strings.TrimSpace(baseURL)
	if base == "" {
		return "", fmt.Errorf("base_url is empty")
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("invalid base_url: %w", err)
	}
	cleanRel := relPath
	if !strings.HasPrefix(cleanRel, "/") {
		cleanRel = "/" + cleanRel
	}
	u.Path = strings.TrimRight(u.Path, "/") + cleanRel
	return u.String(), nil
}

func appendQueryParam(q url.Values, name string, val any) {
	switch typed := val.(type) {
	case []any:
		for _, item := range typed {
			if s, err := scalarToString(item); err == nil {
				q.Add(name, s)
			}
		}
	case []string:
		for _, s := range typed {
			q.Add(name, s)
		}
	default:
		if s, err := scalarToString(val); err == nil {
			q.Set(name, s)
		}
	}
}

func carriesJSONBody(method, contentType string, remainingArgs int) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return remainingArgs > 0
	default:
		return strings.TrimSpace(contentType) != "" && remainingArgs > 0
	}
}

func sanitizeResponseHeaders(h http.Header, secrets ...string) map[string]string {
	out := make(map[string]string)
	for k, vals := range h {
		lower := strings.ToLower(strings.TrimSpace(k))
		if _, strip := strippedResponseHeaders[lower]; strip {
			continue
		}
		if len(vals) > 0 {
			out[k] = redact.String(strings.Join(vals, ", "), secrets...)
		}
	}
	return out
}

func normalizeResponseBody(raw []byte, contentType string, secrets ...string) any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}
	}
	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err == nil {
		return redact.JSONValue(decoded, secrets...)
	}
	return map[string]any{"text": redact.String(string(trimmed), secrets...), "content_type": contentType}
}

func scalarToString(val any) (string, error) {
	switch v := val.(type) {
	case string:
		return v, nil
	case bool:
		if v {
			return "true", nil
		}
		return "false", nil
	case float64, float32, int, int64, int32, uint, uint64, json.Number:
		return fmt.Sprintf("%v", v), nil
	default:
		return "", fmt.Errorf("expected scalar value, got %T", val)
	}
}

func cloneArgs(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
