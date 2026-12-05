package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"text/tabwriter"
	"time"
)

const cliVersion = "0.1.0-mvp"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		printRootUsage(stdout)
		return nil
	}

	ctx := context.Background()
	switch args[0] {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return nil
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "zel %s\n", cliVersion)
		return nil
	case "init":
		return runInit(ctx, args[1:], stdout, stderr)
	case "whoami":
		return runAuthWhoAmI(ctx, args[1:], stdout, stderr)
	case "auth":
		return runAuth(ctx, args[1:], stdout, stderr)
	case "app":
		return runApp(ctx, args[1:], stdout, stderr)
	case "secret":
		return runSecret(ctx, args[1:], stdout, stderr)
	case "connection":
		return runConnection(ctx, args[1:], stdout, stderr)
	case "import":
		return runImport(ctx, args[1:], stdout, stderr)
	case "cap":
		return runCap(ctx, args[1:], stdout, stderr)
	case "registry":
		return runRegistry(ctx, args[1:], stdout, stderr)
	case "exec":
		return runExecCmd(args[1:])
	case "executions":
		return runExecutionsCmd(args[1:])
	case "mcp":
		return runMCPCmd(args[1:])
	case "agents":
		return runAgentsCmd(args[1:])
	case "audit":
		return runAuditCmd(args[1:])
	case "policy":
		return runPolicyCmd(args[1:])
	default:
		printRootUsage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, `Zel CLI — Secure Interoperability & Execution Layer for AI Agents

Usage:
  zel <command> [subcommand] [flags]

Core Commands:
  init              Create a workspace and save API credentials to ~/.zel/config.json
  auth whoami       Display the currently authenticated developer and workspace
  app               Manage registered applications (create, list, get, publish, unpublish, versions)
  secret            Store, list, rotate, and revoke encrypted upstream credentials
  connection        Configure, inspect, and health-check upstream endpoints (set, get, check)
  import            Import OpenAPI 3.x specs or discover MCP servers (openapi, mcp)
  cap               Inspect, review, and govern capabilities (list, inspect, update)
  registry          Query the tenant-scoped discovery registry (list, apps)
  exec              Execute a capability
  executions        List or inspect execution history
  mcp               Inspect agent-facing MCP endpoints and authorized tools
  agents            Manage AI agent identities, credentials, and delegation grants
  policy            Manage fine-grained governance policies
  version           Print CLI version`)
}

// --- zel init ---

type onboardResponse struct {
	Developer struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"developer"`
	Workspace struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"workspace"`
	APIKey    string `json:"api_key"`
	KeyPrefix string `json:"key_prefix"`
}

type whoAmIResponse struct {
	Developer struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"developer"`
	Workspace struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Slug string `json:"slug"`
	} `json:"workspace"`
}

func runInit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	apiURL := fs.String("api-url", "", "Zel Control Plane URL (default http://localhost:8080)")
	apiKey := fs.String("api-key", "", "Attach an existing Zel API key instead of creating a new workspace")
	email := fs.String("email", "", "Developer email address")
	name := fs.String("name", "", "Developer full name")
	wsSlug := fs.String("workspace", "", "Workspace slug (e.g. acme-corp)")
	wsName := fs.String("workspace-name", "", "Workspace display name")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	if *apiURL != "" {
		cfg.APIURL = *apiURL
	}

	// Mode A: Attach an existing API key and verify identity via /v1/whoami.
	if *apiKey != "" {
		cfg.APIKey = *apiKey
		client := newAPIClient(cfg)
		var who whoAmIResponse
		if err := client.do(ctx, http.MethodGet, "/v1/whoami", nil, nil, &who, true); err != nil {
			return err
		}
		cfg.DeveloperID = who.Developer.ID
		cfg.DeveloperEmail = who.Developer.Email
		cfg.WorkspaceID = who.Workspace.ID
		cfg.WorkspaceSlug = who.Workspace.Slug

		savedPath, err := saveConfig(cfg)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(stdout, map[string]any{
				"config_path": savedPath,
				"developer":   who.Developer,
				"workspace":   who.Workspace,
			})
		}
		fmt.Fprintf(stdout, "Authenticated as %s (%s)\n", who.Developer.Name, who.Developer.Email)
		fmt.Fprintf(stdout, "Workspace:        %s (%s)\n", who.Workspace.Name, who.Workspace.Slug)
		fmt.Fprintf(stdout, "Config saved:     %s\n", savedPath)
		return nil
	}

	// Mode B: Onboard a new developer and workspace.
	if *email == "" || *name == "" || *wsSlug == "" {
		return errors.New("required flags: --email, --name, and --workspace (or provide --api-key)")
	}

	client := newAPIClient(cfg)
	payload := map[string]string{
		"email":          *email,
		"name":           *name,
		"workspace_slug": *wsSlug,
		"workspace_name": *wsName,
	}

	var res onboardResponse
	if err := client.do(ctx, http.MethodPost, "/v1/developers", nil, payload, &res, false); err != nil {
		return err
	}

	cfg.APIKey = res.APIKey
	cfg.DeveloperID = res.Developer.ID
	cfg.DeveloperEmail = res.Developer.Email
	cfg.WorkspaceID = res.Workspace.ID
	cfg.WorkspaceSlug = res.Workspace.Slug

	savedPath, err := saveConfig(cfg)
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, map[string]any{
			"config_path": savedPath,
			"developer":   res.Developer,
			"workspace":   res.Workspace,
			"key_prefix":  res.KeyPrefix,
		})
	}

	fmt.Fprintf(stdout, "Workspace initialized: %s (%s)\n", res.Workspace.Name, res.Workspace.ID)
	fmt.Fprintf(stdout, "Developer:             %s <%s>\n", res.Developer.Name, res.Developer.Email)
	fmt.Fprintf(stdout, "API Key Prefix:        %s...\n", res.KeyPrefix)
	fmt.Fprintf(stdout, "Config saved:          %s\n", savedPath)
	return nil
}

// --- zel auth ---

func runAuth(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel auth whoami [--json]")
	}
	switch args[0] {
	case "whoami":
		return runAuthWhoAmI(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected: whoami)", args[0])
	}
}

func runAuthWhoAmI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("auth whoami", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var who whoAmIResponse
	if err := client.do(ctx, http.MethodGet, "/v1/whoami", nil, nil, &who, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, who)
	}

	fmt.Fprintf(stdout, "Control Plane: %s\n", cfg.APIURL)
	fmt.Fprintf(stdout, "Developer:     %s <%s> (%s)\n", who.Developer.Name, who.Developer.Email, who.Developer.ID)
	fmt.Fprintf(stdout, "Workspace:     %s [%s] (%s)\n", who.Workspace.Name, who.Workspace.Slug, who.Workspace.ID)
	return nil
}

// --- zel app ---

type appRecord struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	CreatedBy   string    `json:"created_by"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Environment string    `json:"environment"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func runApp(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel app <create|list|get> [flags]")
	}
	switch args[0] {
	case "create":
		return runAppCreate(ctx, args[1:], stdout, stderr)
	case "list":
		return runAppList(ctx, args[1:], stdout, stderr)
	case "get":
		return runAppGet(ctx, args[1:], stdout, stderr)
	case "publish":
		return runAppPublish(ctx, args[1:], stdout, stderr)
	case "unpublish":
		return runAppUnpublish(ctx, args[1:], stdout, stderr)
	case "versions":
		return runAppVersions(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown app subcommand %q (expected: create, list, get)", args[0])
	}
}

func runAppCreate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app create", flag.ContinueOnError)
	fs.SetOutput(stderr)

	name := fs.String("name", "", "Application name (required)")
	desc := fs.String("description", "", "Application description")
	env := fs.String("env", "production", "Target environment (development, staging, production)")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" {
		return errors.New("flag --name is required")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var created appRecord
	err = client.do(ctx, http.MethodPost, "/v1/applications", nil, map[string]string{
		"name":        *name,
		"description": *desc,
		"environment": *env,
	}, &created, true)
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, created)
	}

	fmt.Fprintf(stdout, "Created application %s\n", created.ID)
	fmt.Fprintf(stdout, "  Name:        %s\n", created.Name)
	fmt.Fprintf(stdout, "  Environment: %s\n", created.Environment)
	fmt.Fprintf(stdout, "  Status:      %s\n", created.Status)
	return nil
}

func runAppList(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	status := fs.String("status", "", "Filter by status (draft, configured, published, disabled)")
	env := fs.String("env", "", "Filter by environment (development, staging, production)")
	owner := fs.String("owner", "", "Filter by owner developer ID or 'me'")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	query := url.Values{}
	if *status != "" {
		query.Set("status", *status)
	}
	if *env != "" {
		query.Set("environment", *env)
	}
	if *owner != "" {
		query.Set("owner", *owner)
	}

	var resp struct {
		Applications []appRecord `json:"applications"`
		Count        int         `json:"count"`
	}
	if err := client.do(ctx, http.MethodGet, "/v1/applications", query, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}

	if len(resp.Applications) == 0 {
		fmt.Fprintln(stdout, "No applications found in this workspace.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tENVIRONMENT\tSTATUS\tCREATED")
	for _, a := range resp.Applications {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			a.ID, a.Name, a.Environment, a.Status, a.CreatedAt.Format("2006-01-02 15:04"))
	}
	return tw.Flush()
}

func runAppGet(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app get", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: zel app get <app_id> [--json]")
	}
	appID := fs.Arg(0)

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var app appRecord
	if err := client.do(ctx, http.MethodGet, "/v1/applications/"+url.PathEscape(appID), nil, nil, &app, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, app)
	}

	fmt.Fprintf(stdout, "ID:          %s\n", app.ID)
	fmt.Fprintf(stdout, "Name:        %s\n", app.Name)
	fmt.Fprintf(stdout, "Description: %s\n", app.Description)
	fmt.Fprintf(stdout, "Environment: %s\n", app.Environment)
	fmt.Fprintf(stdout, "Status:      %s\n", app.Status)
	fmt.Fprintf(stdout, "Created By:  %s\n", app.CreatedBy)
	fmt.Fprintf(stdout, "Created At:  %s\n", app.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(stdout, "Updated At:  %s\n", app.UpdatedAt.Format(time.RFC3339))
	return nil
}

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
