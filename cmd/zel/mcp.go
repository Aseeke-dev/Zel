package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"strings"
)

func runMCPCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zel mcp <endpoint|inspect-tools> [flags]")
	}
	switch args[0] {
	case "endpoint":
		return runMCPEndpointCmd(args[1:])
	case "inspect-tools":
		return runMCPInspectToolsCmd(args[1:])
	default:
		return fmt.Errorf("unknown mcp subcommand %q (expected endpoint or inspect-tools)", args[0])
	}
}

func runMCPEndpointCmd(args []string) error {
	fs := flag.NewFlagSet("mcp endpoint", flag.ContinueOnError)
	appSlug := fs.String("app", "", "Optional published application slug for an app-scoped MCP endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	baseURL := strings.TrimRight(cfg.APIURL, "/")
	endpoint := baseURL + "/v1/mcp"
	serverName := "zel-workspace"
	if slug := strings.TrimSpace(*appSlug); slug != "" {
		endpoint = fmt.Sprintf("%s/v1/apps/%s/mcp", baseURL, url.PathEscape(slug))
		serverName = "zel-" + slug
	}

	snippet, err := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{
			serverName: map[string]any{
				"transport": "streamable_http",
				"url":       endpoint,
				"headers": map[string]string{
					"Authorization": "Bearer <YOUR_ZEL_TOKEN>",
				},
			},
		},
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode MCP client configuration: %w", err)
	}
	fmt.Printf("Streamable HTTP Endpoint: %s\n\nClient Config:\n%s\n", endpoint, snippet)
	return nil
}

func runMCPInspectToolsCmd(args []string) error {
	fs := flag.NewFlagSet("mcp inspect-tools", flag.ContinueOnError)
	appSlug := fs.String("app", "", "Optional published application slug")
	jsonOut := fs.Bool("json", false, "Output raw JSON-RPC response")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional argument %q", fs.Arg(0))
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	path := "/v1/mcp"
	if slug := strings.TrimSpace(*appSlug); slug != "" {
		path = "/v1/apps/" + url.PathEscape(slug) + "/mcp"
	}
	rpcBody, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	if err != nil {
		return fmt.Errorf("encode tools/list request: %w", err)
	}
	rawResp, err := doAPIRequest(cfg, "POST", path, bytes.NewReader(rpcBody), "application/json")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}

	var parsed struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Annotations *struct {
					ReadOnlyHint    *bool `json:"readOnlyHint"`
					DestructiveHint *bool `json:"destructiveHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rawResp, &parsed); err != nil {
		return fmt.Errorf("decode tools/list response: %w", err)
	}
	if parsed.Error != nil {
		return fmt.Errorf("MCP error (%d): %s", parsed.Error.Code, parsed.Error.Message)
	}
	if parsed.Result.Tools == nil {
		return fmt.Errorf("MCP response did not contain a tools list")
	}
	if len(parsed.Result.Tools) == 0 {
		fmt.Println("No authorized tools discovered.")
		return nil
	}
	for _, tool := range parsed.Result.Tools {
		readOnly, destructive := false, false
		if tool.Annotations != nil {
			if tool.Annotations.ReadOnlyHint != nil {
				readOnly = *tool.Annotations.ReadOnlyHint
			}
			if tool.Annotations.DestructiveHint != nil {
				destructive = *tool.Annotations.DestructiveHint
			}
		}
		fmt.Printf("- %-36s readOnly=%-5v destructive=%-5v  %s\n",
			tool.Name, readOnly, destructive, tool.Description)
	}
	return nil
}
