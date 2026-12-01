package openapi

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	"zel/internal/netguard"
)

const maxOpenAPISpecBytes = 5 << 20 // 5 MiB

// FetchAndParseURL validates specURL against SSRF rules, downloads the OpenAPI spec, and parses it.
func FetchAndParseURL(ctx context.Context, specURL string, netOpts netguard.Options, parseOpts ParseOptions) (ParseResult, error) {
	validatedURL, err := netguard.ValidateOutboundURL(ctx, specURL, netOpts)
	if err != nil {
		return ParseResult{}, err
	}

	client := netguard.NewSafeHTTPClient(netOpts, 15*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, validatedURL.String(), nil)
	if err != nil {
		return ParseResult{}, fmt.Errorf("%w: build fetch request: %v", ErrInvalidSpec, err)
	}
	req.Header.Set("Accept", "application/json, application/yaml, text/yaml, */*")

	resp, err := client.Do(req)
	if err != nil {
		return ParseResult{}, fmt.Errorf("%w: fetch spec_url failed: %v", ErrInvalidSpec, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ParseResult{}, fmt.Errorf("%w: upstream spec_url returned HTTP %d", ErrInvalidSpec, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPISpecBytes+1))
	if err != nil {
		return ParseResult{}, fmt.Errorf("%w: read spec response: %v", ErrInvalidSpec, err)
	}
	if len(raw) > maxOpenAPISpecBytes {
		return ParseResult{}, fmt.Errorf("%w: OpenAPI document exceeds maximum size of 5 MiB", ErrInvalidSpec)
	}

	res, err := ParseDocument(raw, parseOpts)
	if err != nil {
		return ParseResult{}, err
	}

	// If the spec omitted servers[], fall back to the origin of specURL.
	if res.BaseURL == "" {
		res.BaseURL = validatedURL.Scheme + "://" + validatedURL.Host
	}
	return res, nil
}
