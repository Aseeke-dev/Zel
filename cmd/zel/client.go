package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type apiClient struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

func newAPIClient(cfg CLIConfig) *apiClient {
	return &apiClient{
		baseURL: strings.TrimRight(cfg.APIURL, "/"),
		apiKey:  strings.TrimSpace(cfg.APIKey),
		http: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

type apiErrorEnvelope struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"request_id"`
	} `json:"error"`
}

func (c *apiClient) do(ctx context.Context, method, path string, query url.Values, body any, out any, requireAuth bool) error {
	var rawBody []byte
	contentType := ""
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		contentType = "application/json"
	}
	return c.send(ctx, method, path, query, contentType, rawBody, out, requireAuth)
}

func (c *apiClient) doRaw(ctx context.Context, method, path, contentType string, rawBody []byte, out any, requireAuth bool) error {
	return c.send(ctx, method, path, nil, contentType, rawBody, out, requireAuth)
}

func (c *apiClient) send(ctx context.Context, method, path string, query url.Values, contentType string, rawBody []byte, out any, requireAuth bool) error {
	if requireAuth && c.apiKey == "" {
		return fmt.Errorf("not authenticated: run `zel init` or set ZEL_API_KEY")
	}

	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	var reader io.Reader
	if len(rawBody) > 0 {
		reader = bytes.NewReader(rawBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("request failed (%s %s): %w", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var env apiErrorEnvelope
		if json.Unmarshal(respBytes, &env) == nil && env.Error.Message != "" {
			if env.Error.RequestID != "" {
				return fmt.Errorf("%s (%s, request_id=%s)", env.Error.Message, env.Error.Code, env.Error.RequestID)
			}
			return fmt.Errorf("%s (%s)", env.Error.Message, env.Error.Code)
		}
		return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}
