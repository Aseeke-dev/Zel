package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

// --- Shared Response DTOs ---

type credentialSummaryView struct {
	ID             string     `json:"id"`
	WorkspaceID    string     `json:"workspace_id"`
	ApplicationID  string     `json:"application_id"`
	VaultRef       string     `json:"vault_ref"`
	CredentialType string     `json:"credential_type"`
	KeyHint        string     `json:"key_hint"`
	Revoked        bool       `json:"revoked"`
	RotatedAt      *time.Time `json:"rotated_at,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type connectionViewDTO struct {
	ID            string                 `json:"id"`
	WorkspaceID   string                 `json:"workspace_id"`
	ApplicationID string                 `json:"application_id"`
	Protocol      string                 `json:"protocol"`
	Transport     string                 `json:"transport"`
	BaseURL       string                 `json:"base_url"`
	NetworkMode   string                 `json:"network_mode"`
	AuthType      string                 `json:"auth_type"`
	CredentialID  *string                `json:"credential_id,omitempty"`
	HealthStatus  string                 `json:"health_status"`
	LastError     string                 `json:"last_error,omitempty"`
	LastCheckedAt *time.Time             `json:"last_checked_at,omitempty"`
	Credential    *credentialSummaryView `json:"credential,omitempty"`
	CreatedAt     time.Time              `json:"created_at"`
	UpdatedAt     time.Time              `json:"updated_at"`
}

type capabilityDTO struct {
	ID                   string `json:"id"`
	ApplicationID        string `json:"application_id"`
	Name                 string `json:"name"`
	Description          string `json:"description"`
	SourceProtocol       string `json:"source_protocol"`
	RiskLevel            string `json:"risk_level"`
	ConfirmationRequired bool   `json:"confirmation_required"`
	Enabled              bool   `json:"enabled"`
	Status               string `json:"status"`
	ExecutionMapping     struct {
		Method      string `json:"method"`
		Path        string `json:"path"`
		MCPToolName string `json:"mcp_tool_name"`
	} `json:"execution_mapping"`
}

// --- zel secret ---

func runSecret(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel secret <set|list|rotate|revoke> [flags]")
	}
	switch args[0] {
	case "set":
		return runSecretSet(ctx, args[1:], stdout, stderr)
	case "list":
		return runSecretList(ctx, args[1:], stdout, stderr)
	case "rotate":
		return runSecretRotate(ctx, args[1:], stdout, stderr)
	case "revoke":
		return runSecretRevoke(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown secret subcommand %q (expected: set, list, rotate, revoke)", args[0])
	}
}

func buildSecretPayload(credType, apiKey, headerName, inLoc, queryParam, token, username, password, clientID, clientSecret, tokenURL, accessToken, refreshToken string) (map[string]any, error) {
	switch strings.ToLower(strings.TrimSpace(credType)) {
	case "api_key":
		if strings.TrimSpace(apiKey) == "" {
			return nil, errors.New("flag --key is required when --type=api_key")
		}
		secret := map[string]any{
			"api_key": apiKey,
			"in":      inLoc,
		}
		if headerName != "" {
			secret["header_name"] = headerName
		}
		if queryParam != "" {
			secret["query_param"] = queryParam
		}
		return secret, nil

	case "bearer":
		if strings.TrimSpace(token) == "" {
			return nil, errors.New("flag --token is required when --type=bearer")
		}
		return map[string]any{"token": token}, nil

	case "basic":
		if strings.TrimSpace(username) == "" || strings.TrimSpace(password) == "" {
			return nil, errors.New("flags --username and --password are required when --type=basic")
		}
		return map[string]any{
			"username": username,
			"password": password,
		}, nil

	case "oauth2":
		if strings.TrimSpace(accessToken) == "" && (strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "") {
			return nil, errors.New("when --type=oauth2, provide either --client-id + --client-secret or --access-token")
		}
		secret := map[string]any{}
		if clientID != "" {
			secret["client_id"] = clientID
		}
		if clientSecret != "" {
			secret["client_secret"] = clientSecret
		}
		if tokenURL != "" {
			secret["token_url"] = tokenURL
		}
		if accessToken != "" {
			secret["access_token"] = accessToken
		}
		if refreshToken != "" {
			secret["refresh_token"] = refreshToken
		}
		return secret, nil

	default:
		return nil, fmt.Errorf("unsupported --type %q (expected: api_key, bearer, basic, oauth2)", credType)
	}
}

func runSecretSet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	credType := fs.String("type", "", "Credential type: api_key, bearer, basic, oauth2 (required)")
	apiKey := fs.String("key", "", "API key value (for --type=api_key)")
	headerName := fs.String("header", "X-API-Key", "Header name for API key (default X-API-Key)")
	inLoc := fs.String("in", "header", "API key location: header or query")
	queryParam := fs.String("query-param", "", "Query parameter name when --in=query")
	token := fs.String("token", "", "Bearer token value (for --type=bearer)")
	username := fs.String("username", "", "Basic auth username (for --type=basic)")
	password := fs.String("password", "", "Basic auth password (for --type=basic)")
	clientID := fs.String("client-id", "", "OAuth2 client ID (for --type=oauth2)")
	clientSecret := fs.String("client-secret", "", "OAuth2 client secret (for --type=oauth2)")
	tokenURL := fs.String("token-url", "", "OAuth2 token endpoint URL")
	accessToken := fs.String("access-token", "", "OAuth2 access token")
	refreshToken := fs.String("refresh-token", "", "OAuth2 refresh token")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}
	if strings.TrimSpace(*credType) == "" {
		return errors.New("flag --type is required (api_key, bearer, basic, oauth2)")
	}

	secretPayload, err := buildSecretPayload(
		*credType, *apiKey, *headerName, *inLoc, *queryParam,
		*token, *username, *password,
		*clientID, *clientSecret, *tokenURL, *accessToken, *refreshToken,
	)
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var created credentialSummaryView
	err = client.do(ctx, http.MethodPost, "/v1/applications/"+url.PathEscape(*appID)+"/credentials", nil, map[string]any{
		"credential_type": strings.ToLower(strings.TrimSpace(*credType)),
		"secret":          secretPayload,
	}, &created, true)
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, created)
	}

	fmt.Fprintf(stdout, "Stored encrypted credential %s\n", created.ID)
	fmt.Fprintf(stdout, "  Vault Ref: %s\n", created.VaultRef)
	fmt.Fprintf(stdout, "  Type:      %s\n", created.CredentialType)
	fmt.Fprintf(stdout, "  Hint:      %s\n", created.KeyHint)
	return nil
}

func runSecretList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("secret list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var resp struct {
		Credentials []credentialSummaryView `json:"credentials"`
		Count       int                     `json:"count"`
	}
	if err := client.do(ctx, http.MethodGet, "/v1/applications/"+url.PathEscape(*appID)+"/credentials", nil, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}
	if len(resp.Credentials) == 0 {
		fmt.Fprintln(stdout, "No credentials stored for this application.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTYPE\tKEY HINT\tSTATUS\tVAULT REF")
	for _, c := range resp.Credentials {
		status := "active"
		if c.Revoked {
			status = "revoked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.ID, c.CredentialType, c.KeyHint, status, c.VaultRef)
	}
	return tw.Flush()
}

func runSecretRotate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("secret rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	credID := fs.String("id", "", "Credential ID (required)")
	credType := fs.String("type", "", "Credential type: api_key, bearer, basic, oauth2 (required)")
	apiKey := fs.String("key", "", "New API key value")
	headerName := fs.String("header", "X-API-Key", "Header name for API key")
	inLoc := fs.String("in", "header", "API key location: header or query")
	queryParam := fs.String("query-param", "", "Query parameter name")
	token := fs.String("token", "", "New bearer token")
	username := fs.String("username", "", "New basic auth username")
	password := fs.String("password", "", "New basic auth password")
	clientID := fs.String("client-id", "", "New OAuth2 client ID")
	clientSecret := fs.String("client-secret", "", "New OAuth2 client secret")
	tokenURL := fs.String("token-url", "", "New OAuth2 token URL")
	accessToken := fs.String("access-token", "", "New OAuth2 access token")
	refreshToken := fs.String("refresh-token", "", "New OAuth2 refresh token")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" || strings.TrimSpace(*credID) == "" || strings.TrimSpace(*credType) == "" {
		return errors.New("flags --app, --id, and --type are required")
	}

	secretPayload, err := buildSecretPayload(
		*credType, *apiKey, *headerName, *inLoc, *queryParam,
		*token, *username, *password,
		*clientID, *clientSecret, *tokenURL, *accessToken, *refreshToken,
	)
	if err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var updated credentialSummaryView
	path := fmt.Sprintf("/v1/applications/%s/credentials/%s/rotate", url.PathEscape(*appID), url.PathEscape(*credID))
	if err := client.do(ctx, http.MethodPost, path, nil, map[string]any{"secret": secretPayload}, &updated, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, updated)
	}
	fmt.Fprintf(stdout, "Rotated credential %s (new hint: %s)\n", updated.ID, updated.KeyHint)
	return nil
}

func runSecretRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("secret revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	credID := fs.String("id", "", "Credential ID (required)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" || strings.TrimSpace(*credID) == "" {
		return errors.New("flags --app and --id are required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	path := fmt.Sprintf("/v1/applications/%s/credentials/%s", url.PathEscape(*appID), url.PathEscape(*credID))
	if err := client.do(ctx, http.MethodDelete, path, nil, nil, nil, true); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Revoked credential %s\n", *credID)
	return nil
}

// --- zel connection ---

func runConnection(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel connection <set|get|check> [flags]")
	}
	switch args[0] {
	case "set":
		return runConnectionSet(ctx, args[1:], stdout, stderr)
	case "get":
		return runConnectionGet(ctx, args[1:], stdout, stderr)
	case "check":
		return runConnectionCheck(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown connection subcommand %q (expected: set, get, check)", args[0])
	}
}

func runConnectionSet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("connection set", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	baseURL := fs.String("base-url", "", "Upstream base URL or MCP endpoint URL (required)")
	protocol := fs.String("protocol", "rest", "Upstream protocol: rest or mcp (default rest)")
	transport := fs.String("transport", "", "Transport: http (rest), streamable_http or sse (mcp)")
	authType := fs.String("auth", "none", "Authentication mode: none, api_key, bearer, basic, oauth2")
	credID := fs.String("credential", "", "Vault credential ID (required when --auth != none)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" || strings.TrimSpace(*baseURL) == "" {
		return errors.New("flags --app and --base-url are required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	payload := map[string]any{
		"protocol":  strings.ToLower(strings.TrimSpace(*protocol)),
		"base_url":  strings.TrimSpace(*baseURL),
		"auth_type": strings.ToLower(strings.TrimSpace(*authType)),
	}
	if strings.TrimSpace(*transport) != "" {
		payload["transport"] = strings.ToLower(strings.TrimSpace(*transport))
	}
	if strings.TrimSpace(*credID) != "" {
		payload["credential_id"] = strings.TrimSpace(*credID)
	}

	var view connectionViewDTO
	if err := client.do(ctx, http.MethodPut, "/v1/applications/"+url.PathEscape(*appID)+"/connection", nil, payload, &view, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, view)
	}

	fmt.Fprintf(stdout, "Configured connection %s for application %s\n", view.ID, view.ApplicationID)
	fmt.Fprintf(stdout, "  Protocol:   %s (%s)\n", view.Protocol, view.Transport)
	fmt.Fprintf(stdout, "  Base URL:   %s\n", view.BaseURL)
	fmt.Fprintf(stdout, "  Auth Type:  %s\n", view.AuthType)
	if view.Credential != nil {
		fmt.Fprintf(stdout, "  Credential: %s (%s)\n", view.Credential.VaultRef, view.Credential.KeyHint)
	}
	return nil
}

func runConnectionGet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("connection get", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var view connectionViewDTO
	if err := client.do(ctx, http.MethodGet, "/v1/applications/"+url.PathEscape(*appID)+"/connection", nil, nil, &view, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, view)
	}

	fmt.Fprintf(stdout, "Connection:   %s\n", view.ID)
	fmt.Fprintf(stdout, "Application:  %s\n", view.ApplicationID)
	fmt.Fprintf(stdout, "Protocol:     %s (%s)\n", view.Protocol, view.Transport)
	fmt.Fprintf(stdout, "Base URL:     %s\n", view.BaseURL)
	fmt.Fprintf(stdout, "Auth Type:    %s\n", view.AuthType)
	fmt.Fprintf(stdout, "Health:       %s\n", view.HealthStatus)
	if view.Credential != nil {
		fmt.Fprintf(stdout, "Credential:   %s (%s)\n", view.Credential.VaultRef, view.Credential.KeyHint)
	}
	return nil
}

// --- zel import openapi ---

func runImport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel import <openapi|mcp> [flags]")
	}
	switch args[0] {
	case "openapi":
		return runImportOpenAPI(ctx, args[1:], stdout, stderr)
	case "mcp":
		return runImportMCP(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown import subcommand %q (expected: openapi, mcp)", args[0])
	}
}

func runImportOpenAPI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("import openapi", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	filePath := fs.String("file", "", "Path to local OpenAPI 3.0/3.1 JSON or YAML file")
	specURL := fs.String("url", "", "HTTPS URL to remote OpenAPI 3.0/3.1 JSON or YAML specification")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}
	hasFile := strings.TrimSpace(*filePath) != ""
	hasURL := strings.TrimSpace(*specURL) != ""
	if hasFile == hasURL {
		return errors.New("specify exactly one of --file <path> or --url <https://...>")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var res struct {
		ApplicationID    string `json:"application_id"`
		Title            string `json:"title"`
		Version          string `json:"version"`
		OpenAPIVersion   string `json:"openapi_version"`
		SuggestedBaseURL string `json:"suggested_base_url"`
		SecuritySchemes  []struct {
			Name   string `json:"name"`
			Type   string `json:"type"`
			Scheme string `json:"scheme"`
		} `json:"security_schemes"`
		ImportedCount int             `json:"imported_count"`
		Capabilities  []capabilityDTO `json:"capabilities"`
		Warnings      []string        `json:"warnings"`
	}

	endpoint := "/v1/applications/" + url.PathEscape(*appID) + "/import/openapi"
	if hasFile {
		rawSpec, err := os.ReadFile(*filePath)
		if err != nil {
			return fmt.Errorf("read OpenAPI file %s: %w", *filePath, err)
		}
		ct := "application/yaml"
		if strings.EqualFold(filepath.Ext(*filePath), ".json") {
			ct = "application/json"
		}
		if err := client.doRaw(ctx, http.MethodPost, endpoint, ct, rawSpec, &res, true); err != nil {
			return err
		}
	} else {
		if err := client.do(ctx, http.MethodPost, endpoint, nil, map[string]string{"spec_url": strings.TrimSpace(*specURL)}, &res, true); err != nil {
			return err
		}
	}

	if *asJSON {
		return printJSON(stdout, res)
	}

	fmt.Fprintf(stdout, "Imported %d capabilities from %s (v%s, OpenAPI %s)\n", res.ImportedCount, res.Title, res.Version, res.OpenAPIVersion)
	if res.SuggestedBaseURL != "" {
		fmt.Fprintf(stdout, "Suggested Base URL: %s\n", res.SuggestedBaseURL)
	}
	if len(res.SecuritySchemes) > 0 {
		schemes := make([]string, 0, len(res.SecuritySchemes))
		for _, s := range res.SecuritySchemes {
			schemes = append(schemes, fmt.Sprintf("%s (%s)", s.Name, s.Type))
		}
		fmt.Fprintf(stdout, "Security Schemes:   %s\n", strings.Join(schemes, ", "))
	}
	fmt.Fprintln(stdout)
	printCapabilitiesTable(stdout, res.Capabilities)
	fmt.Fprintln(stdout, "\nAll imported capabilities start as disabled drafts until reviewed and approved.")
	return nil
}

// --- zel cap ---

func runCap(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel cap <list|inspect|update|test> [flags]")
	}
	switch args[0] {
	case "list":
		return runCapList(ctx, args[1:], stdout, stderr)
	case "inspect":
		return runCapInspect(ctx, args[1:], stdout, stderr)
	case "update":
		return runCapUpdate(ctx, args[1:], stdout, stderr)
	case "test":
		return runCapTestCmd(args[1:])
	default:
		return fmt.Errorf("unknown cap subcommand %q (expected: list, inspect, update)", args[0])
	}
}

func runCapList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cap list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var resp struct {
		Capabilities []capabilityDTO `json:"capabilities"`
		Count        int             `json:"count"`
	}
	if err := client.do(ctx, http.MethodGet, "/v1/applications/"+url.PathEscape(*appID)+"/capabilities", nil, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}
	if len(resp.Capabilities) == 0 {
		fmt.Fprintln(stdout, "No capabilities registered for this application.")
		return nil
	}

	printCapabilitiesTable(stdout, resp.Capabilities)
	return nil
}

func printCapabilitiesTable(w io.Writer, caps []capabilityDTO) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tTARGET\tRISK\tCONFIRM\tENABLED\tSTATUS")
	for _, c := range caps {
		target := c.ExecutionMapping.MCPToolName
		if c.SourceProtocol == "rest" {
			target = c.ExecutionMapping.Method + " " + c.ExecutionMapping.Path
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%v\t%s\n",
			c.ID, c.Name, target, c.RiskLevel, c.ConfirmationRequired, c.Enabled, c.Status)
	}
	_ = tw.Flush()
}

func runConnectionCheck(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("connection check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var res struct {
		ApplicationID string `json:"application_id"`
		ConnectionID  string `json:"connection_id"`
		Protocol      string `json:"protocol"`
		Transport     string `json:"transport"`
		BaseURL       string `json:"base_url"`
		Healthy       bool   `json:"healthy"`
		HealthStatus  string `json:"health_status"`
		LatencyMs     int64  `json:"latency_ms"`
		ServerInfo    *struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"server_info,omitempty"`
		ProtocolVersion      string `json:"protocol_version,omitempty"`
		DiscoveredToolsCount *int   `json:"discovered_tools_count,omitempty"`
		HTTPStatus           int    `json:"http_status,omitempty"`
		Error                string `json:"error,omitempty"`
		Hint                 string `json:"hint,omitempty"`
	}

	endpoint := "/v1/applications/" + url.PathEscape(*appID) + "/connection/check"
	if err := client.do(ctx, http.MethodPost, endpoint, nil, nil, &res, true); err != nil {
		return err
	}

	if *asJSON {
		if err := printJSON(stdout, res); err != nil {
			return err
		}
		if !res.Healthy {
			return fmt.Errorf("connection health check failed: %s", res.Error)
		}
		return nil
	}

	statusLabel := strings.ToUpper(res.HealthStatus)
	if statusLabel == "" {
		if res.Healthy {
			statusLabel = "HEALTHY"
		} else {
			statusLabel = "UNHEALTHY"
		}
	}

	fmt.Fprintf(stdout, "Connection Check: %s (%dms)\n", statusLabel, res.LatencyMs)
	fmt.Fprintf(stdout, "  Connection ID: %s\n", res.ConnectionID)
	fmt.Fprintf(stdout, "  Protocol:      %s (%s)\n", res.Protocol, res.Transport)
	fmt.Fprintf(stdout, "  Endpoint:      %s\n", res.BaseURL)
	if res.ServerInfo != nil && res.ServerInfo.Name != "" {
		if res.ServerInfo.Version != "" {
			fmt.Fprintf(stdout, "  MCP Server:    %s (%s)\n", res.ServerInfo.Name, res.ServerInfo.Version)
		} else {
			fmt.Fprintf(stdout, "  MCP Server:    %s\n", res.ServerInfo.Name)
		}
	}
	if res.ProtocolVersion != "" {
		fmt.Fprintf(stdout, "  MCP Protocol:  %s\n", res.ProtocolVersion)
	}
	if res.DiscoveredToolsCount != nil {
		fmt.Fprintf(stdout, "  Tools Found:   %d\n", *res.DiscoveredToolsCount)
	}
	if res.HTTPStatus > 0 {
		fmt.Fprintf(stdout, "  HTTP Status:   %d\n", res.HTTPStatus)
	}
	if !res.Healthy {
		if res.Error != "" {
			fmt.Fprintf(stdout, "  Error:         %s\n", res.Error)
		}
		if res.Hint != "" {
			fmt.Fprintf(stdout, "  Hint:          %s\n", res.Hint)
		}
		return fmt.Errorf("connection health check failed: %s", res.Error)
	}
	return nil
}

func runImportMCP(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("import mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	appID := fs.String("app", "", "Application ID (required)")
	serverURL := fs.String("url", "", "Upstream MCP server URL (e.g., https://mcp.example.com/mcp)")
	transport := fs.String("transport", "", "MCP transport: streamable-http or sse")
	authType := fs.String("auth", "", "Optional authentication mode: none, api_key, bearer, basic, oauth2")
	credID := fs.String("credential", "", "Optional Vault credential ID")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*appID) == "" {
		return errors.New("flag --app is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	payload := map[string]any{}
	if strings.TrimSpace(*serverURL) != "" {
		payload["server_url"] = strings.TrimSpace(*serverURL)
	}
	if strings.TrimSpace(*transport) != "" {
		payload["transport"] = strings.TrimSpace(*transport)
	}
	if strings.TrimSpace(*authType) != "" {
		payload["auth_type"] = strings.ToLower(strings.TrimSpace(*authType))
	}
	if strings.TrimSpace(*credID) != "" {
		payload["credential_id"] = strings.TrimSpace(*credID)
	}

	var res struct {
		ApplicationID string            `json:"application_id"`
		Connection    connectionViewDTO `json:"connection"`
		ServerInfo    struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"server_info"`
		ProtocolVersion string          `json:"protocol_version"`
		Transport       string          `json:"transport"`
		SessionID       string          `json:"session_id"`
		LatencyMs       int64           `json:"latency_ms"`
		ImportedCount   int             `json:"imported_count"`
		Capabilities    []capabilityDTO `json:"capabilities"`
		Warnings        []string        `json:"warnings"`
	}

	endpoint := "/v1/applications/" + url.PathEscape(*appID) + "/import/mcp"
	if err := client.do(ctx, http.MethodPost, endpoint, nil, payload, &res, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, res)
	}

	serverLabel := res.Connection.BaseURL
	if res.ServerInfo.Name != "" {
		serverLabel = res.ServerInfo.Name
		if res.ServerInfo.Version != "" {
			serverLabel += " v" + res.ServerInfo.Version
		}
	}

	fmt.Fprintf(stdout, "Imported %d capabilities from MCP server %s (%s, %dms)\n", res.ImportedCount, serverLabel, res.Transport, res.LatencyMs)
	fmt.Fprintf(stdout, "Endpoint: %s\n", res.Connection.BaseURL)
	if res.ProtocolVersion != "" {
		fmt.Fprintf(stdout, "Protocol: %s\n", res.ProtocolVersion)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "Warning:  %s\n", w)
	}
	fmt.Fprintln(stdout)
	printCapabilitiesTable(stdout, res.Capabilities)
	fmt.Fprintln(stdout, "\nAll imported MCP tools start as disabled drafts until reviewed and approved.")
	return nil
}
