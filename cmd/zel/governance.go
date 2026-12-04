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
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// optionalBoolFlag supports both `--flag` (true) and `--flag=true|false` while distinguishing unset flags.
type optionalBoolFlag struct {
	set   bool
	value bool
}

func (b *optionalBoolFlag) String() string {
	if !b.set {
		return ""
	}
	return strconv.FormatBool(b.value)
}

func (b *optionalBoolFlag) Set(s string) error {
	v, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	b.set = true
	b.value = v
	return nil
}

func (b *optionalBoolFlag) IsBoolFlag() bool { return true }

// parsePositionalIDAndFlags allows passing the resource ID either before or after flags
// (e.g., `zel cap update cap_123 --enable` or `zel cap update --enable cap_123`).
func parsePositionalIDAndFlags(fs *flag.FlagSet, args []string) (string, error) {
	var positionalID string
	flagArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positionalID = strings.TrimSpace(args[0])
		flagArgs = args[1:]
	}
	if err := fs.Parse(flagArgs); err != nil {
		return "", err
	}
	if positionalID == "" && fs.NArg() > 0 {
		positionalID = strings.TrimSpace(fs.Arg(0))
	}
	return positionalID, nil
}

type capabilityDetailDTO struct {
	ID                   string         `json:"id"`
	WorkspaceID          string         `json:"workspace_id"`
	ApplicationID        string         `json:"application_id"`
	VersionID            string         `json:"version_id,omitempty"`
	Name                 string         `json:"name"`
	Description          string         `json:"description"`
	SourceProtocol       string         `json:"source_protocol"`
	ExecutionMapping     map[string]any `json:"execution_mapping"`
	InputSchema          map[string]any `json:"input_schema"`
	OutputSchema         map[string]any `json:"output_schema"`
	RequiredPermissions  []string       `json:"required_permissions"`
	RiskLevel            string         `json:"risk_level"`
	ConfirmationRequired bool           `json:"confirmation_required"`
	TimeoutMs            int            `json:"timeout_ms"`
	RateLimitRPM         *int           `json:"rate_limit_rpm,omitempty"`
	Enabled              bool           `json:"enabled"`
	Status               string         `json:"status"`
	CreatedAt            time.Time      `json:"created_at"`
	UpdatedAt            time.Time      `json:"updated_at"`
}

// --- zel cap inspect & zel cap update ---

func runCapInspect(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cap inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)

	asJSON := fs.Bool("json", false, "Output raw JSON")
	capID, err := parsePositionalIDAndFlags(fs, args)
	if err != nil {
		return err
	}
	if capID == "" {
		return errors.New("usage: zel cap inspect <cap_id> [--json]")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var detail capabilityDetailDTO
	if err := client.do(ctx, http.MethodGet, "/v1/capabilities/"+url.PathEscape(capID), nil, nil, &detail, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, detail)
	}

	target := fmt.Sprintf("%v", detail.ExecutionMapping["mcp_tool_name"])
	if detail.SourceProtocol == "rest" {
		target = fmt.Sprintf("%v %v", detail.ExecutionMapping["method"], detail.ExecutionMapping["path"])
	}

	perms := "none"
	if len(detail.RequiredPermissions) > 0 {
		perms = strings.Join(detail.RequiredPermissions, ", ")
	}

	fmt.Fprintf(stdout, "Capability:   %s (%s)\n", detail.Name, detail.ID)
	fmt.Fprintf(stdout, "Application:  %s\n", detail.ApplicationID)
	fmt.Fprintf(stdout, "Protocol:     %s\n", detail.SourceProtocol)
	fmt.Fprintf(stdout, "Target:       %s\n", strings.TrimSpace(target))
	fmt.Fprintf(stdout, "Risk Level:   %s (confirmation_required=%v)\n", detail.RiskLevel, detail.ConfirmationRequired)
	fmt.Fprintf(stdout, "State:        enabled=%v, status=%s\n", detail.Enabled, detail.Status)
	if detail.VersionID != "" {
		fmt.Fprintf(stdout, "Version ID:   %s\n", detail.VersionID)
	}
	fmt.Fprintf(stdout, "Permissions:  %s\n", perms)
	fmt.Fprintf(stdout, "Description:  %s\n", detail.Description)

	schemaBytes, err := json.MarshalIndent(detail.InputSchema, "  ", "  ")
	if err == nil {
		fmt.Fprintf(stdout, "Input Schema:\n  %s\n", string(schemaBytes))
	}
	return nil
}

func runCapUpdate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cap update", flag.ContinueOnError)
	fs.SetOutput(stderr)

	name := fs.String("name", "", "Updated capability name")
	desc := fs.String("description", "", "Updated capability description")
	risk := fs.String("risk", "", "Risk level: low, medium, or high")
	permsCSV := fs.String("permissions", "", "Comma-separated required permissions/scopes (e.g., orders:read,orders:write)")
	schemaFile := fs.String("schema-file", "", "Path to JSON file containing updated input_schema")
	enable := fs.Bool("enable", false, "Approve and enable this capability")
	disable := fs.Bool("disable", false, "Disable this capability")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	timeoutMs := fs.Int("timeout-ms", 0, "Per-capability upstream timeout in milliseconds (100-60000)")
	rateLimitRPM := fs.Int("rate-limit-rpm", 0, "Per-capability rate limit in requests per minute")

	var confirmFlag optionalBoolFlag
	fs.Var(&confirmFlag, "confirm", "Require explicit human/caller confirmation (true/false)")

	capID, err := parsePositionalIDAndFlags(fs, args)
	if err != nil {
		return err
	}
	if capID == "" {
		return errors.New("usage: zel cap update <cap_id> [--enable|--disable] [--risk low|medium|high] [--confirm=true|false] [--name ...] [--description ...] [--permissions ...] [--timeout-ms <100-60000>] [--rate-limit-rpm <rpm>] [--schema-file path.json]")
	}
	if *enable && *disable {
		return errors.New("--enable and --disable cannot be used together")
	}

	payload := map[string]any{}
	if strings.TrimSpace(*name) != "" {
		payload["name"] = strings.TrimSpace(*name)
	}
	if strings.TrimSpace(*desc) != "" {
		payload["description"] = strings.TrimSpace(*desc)
	}
	if strings.TrimSpace(*risk) != "" {
		payload["risk_level"] = strings.ToLower(strings.TrimSpace(*risk))
	}
	if confirmFlag.set {
		payload["confirmation_required"] = confirmFlag.value
	}
	if *enable {
		payload["enabled"] = true
	} else if *disable {
		payload["enabled"] = false
	}
	if *timeoutMs > 0 {
		payload["timeout_ms"] = *timeoutMs
	}
	if *rateLimitRPM > 0 {
		payload["rate_limit_rpm"] = *rateLimitRPM
	}

	// Detect whether --permissions was explicitly passed (allows clearing permissions with --permissions "")
	permissionsSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "permissions" {
			permissionsSet = true
		}
	})
	if permissionsSet {
		var list []string
		for _, p := range strings.Split(*permsCSV, ",") {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				list = append(list, trimmed)
			}
		}
		if list == nil {
			list = []string{}
		}
		payload["required_permissions"] = list
	}

	if strings.TrimSpace(*schemaFile) != "" {
		rawSchema, err := os.ReadFile(*schemaFile)
		if err != nil {
			return fmt.Errorf("read schema file %s: %w", *schemaFile, err)
		}
		var parsedSchema map[string]any
		if err := json.Unmarshal(rawSchema, &parsedSchema); err != nil {
			return fmt.Errorf("parse schema JSON: %w", err)
		}
		payload["input_schema"] = parsedSchema
	}

	if len(payload) == 0 {
		return errors.New("specify at least one update flag (--enable, --disable, --risk, --confirm, --name, --description, --permissions, or --schema-file)")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var updated capabilityDetailDTO
	if err := client.do(ctx, http.MethodPatch, "/v1/capabilities/"+url.PathEscape(capID), nil, payload, &updated, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, updated)
	}

	fmt.Fprintf(stdout, "Updated capability %s (%s)\n", updated.Name, updated.ID)
	fmt.Fprintf(stdout, "  Risk Level:   %s (confirm=%v)\n", updated.RiskLevel, updated.ConfirmationRequired)
	fmt.Fprintf(stdout, "  State:        enabled=%v, status=%s\n", updated.Enabled, updated.Status)
	return nil
}

// --- zel app publish, unpublish & versions ---

func runAppPublish(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app publish", flag.ContinueOnError)
	fs.SetOutput(stderr)

	asJSON := fs.Bool("json", false, "Output raw JSON")
	appID, err := parsePositionalIDAndFlags(fs, args)
	if err != nil {
		return err
	}
	if appID == "" {
		return errors.New("usage: zel app publish <app_id> [--json]")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var res struct {
		Application struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Environment string `json:"environment"`
			Status      string `json:"status"`
		} `json:"application"`
		Version struct {
			ID            string `json:"id"`
			VersionNumber int    `json:"version_number"`
			Snapshot      struct {
				Capabilities []capabilityDTO `json:"capabilities"`
			} `json:"snapshot"`
		} `json:"version"`
	}

	if err := client.do(ctx, http.MethodPost, "/v1/applications/"+url.PathEscape(appID)+"/publish", nil, nil, &res, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, res)
	}

	fmt.Fprintf(stdout, "Published application %s (%s)\n", res.Application.Name, res.Application.ID)
	fmt.Fprintf(stdout, "  Status:       %s\n", res.Application.Status)
	fmt.Fprintf(stdout, "  Version:      v%d (%s)\n", res.Version.VersionNumber, res.Version.ID)
	fmt.Fprintf(stdout, "  Capabilities: %d approved tools snapshotted\n", len(res.Version.Snapshot.Capabilities))
	return nil
}

func runAppUnpublish(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app unpublish", flag.ContinueOnError)
	fs.SetOutput(stderr)

	asJSON := fs.Bool("json", false, "Output raw JSON")
	appID, err := parsePositionalIDAndFlags(fs, args)
	if err != nil {
		return err
	}
	if appID == "" {
		return errors.New("usage: zel app unpublish <app_id> [--json]")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var updated struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := client.do(ctx, http.MethodPost, "/v1/applications/"+url.PathEscape(appID)+"/unpublish", nil, nil, &updated, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, updated)
	}

	fmt.Fprintf(stdout, "Unpublished application %s (%s) -> status=%s\n", updated.Name, updated.ID, updated.Status)
	return nil
}

func runAppVersions(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("app versions", flag.ContinueOnError)
	fs.SetOutput(stderr)

	asJSON := fs.Bool("json", false, "Output raw JSON")
	appID, err := parsePositionalIDAndFlags(fs, args)
	if err != nil {
		return err
	}
	if appID == "" {
		return errors.New("usage: zel app versions <app_id> [--json]")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var resp struct {
		Versions []struct {
			ID            string    `json:"id"`
			VersionNumber int       `json:"version_number"`
			PublishedBy   string    `json:"published_by"`
			CreatedAt     time.Time `json:"created_at"`
			Snapshot      struct {
				Capabilities []capabilityDTO `json:"capabilities"`
			} `json:"snapshot"`
		} `json:"versions"`
		Count int `json:"count"`
	}
	if err := client.do(ctx, http.MethodGet, "/v1/applications/"+url.PathEscape(appID)+"/versions", nil, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}
	if len(resp.Versions) == 0 {
		fmt.Fprintln(stdout, "No published versions found for this application.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VERSION\tVERSION ID\tCAPABILITIES\tPUBLISHED BY\tCREATED AT")
	for _, v := range resp.Versions {
		fmt.Fprintf(tw, "v%d\t%s\t%d\t%s\t%s\n",
			v.VersionNumber, v.ID, len(v.Snapshot.Capabilities), v.PublishedBy, v.CreatedAt.Format(time.RFC3339))
	}
	return tw.Flush()
}

// --- zel registry ---

func runRegistry(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: zel registry <list|apps> [flags]")
	}
	switch args[0] {
	case "list":
		return runRegistryCapabilities(ctx, args[1:], stdout, stderr)
	case "apps":
		return runRegistryApplications(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown registry subcommand %q (expected: list, apps)", args[0])
	}
}

func runRegistryCapabilities(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("registry list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	queryStr := fs.String("q", "", "Search query across capability name, description, or application")
	appFilter := fs.String("app", "", "Filter by application ID or slug")
	protocol := fs.String("protocol", "", "Filter by protocol: rest or mcp")
	risk := fs.String("risk", "", "Filter by risk level: low, medium, or high")
	enabled := fs.String("enabled", "", "Filter by enabled state: true (default), false, or all")
	includeUnpub := fs.Bool("include-unpublished", false, "Include capabilities from unpublished applications")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	params := url.Values{}
	if strings.TrimSpace(*queryStr) != "" {
		params.Set("q", strings.TrimSpace(*queryStr))
	}
	if strings.TrimSpace(*appFilter) != "" {
		params.Set("application_id", strings.TrimSpace(*appFilter))
	}
	if strings.TrimSpace(*protocol) != "" {
		params.Set("protocol", strings.ToLower(strings.TrimSpace(*protocol)))
	}
	if strings.TrimSpace(*risk) != "" {
		params.Set("risk_level", strings.ToLower(strings.TrimSpace(*risk)))
	}
	if strings.TrimSpace(*enabled) != "" {
		params.Set("enabled", strings.ToLower(strings.TrimSpace(*enabled)))
	}
	if *includeUnpub {
		params.Set("include_unpublished", "true")
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var resp struct {
		Capabilities []struct {
			ID                   string `json:"id"`
			ApplicationName      string `json:"application_name"`
			ApplicationSlug      string `json:"application_slug"`
			VersionNumber        *int   `json:"version_number,omitempty"`
			Name                 string `json:"name"`
			SourceProtocol       string `json:"source_protocol"`
			Target               string `json:"target"`
			RiskLevel            string `json:"risk_level"`
			ConfirmationRequired bool   `json:"confirmation_required"`
			Enabled              bool   `json:"enabled"`
		} `json:"capabilities"`
		Count int `json:"count"`
	}

	if err := client.do(ctx, http.MethodGet, "/v1/registry/capabilities", params, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}
	if len(resp.Capabilities) == 0 {
		fmt.Fprintln(stdout, "No matching capabilities found in the tenant registry.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tAPP\tNAME\tPROTOCOL\tTARGET\tRISK\tCONFIRM\tVER")
	for _, c := range resp.Capabilities {
		verStr := "-"
		if c.VersionNumber != nil {
			verStr = fmt.Sprintf("v%d", *c.VersionNumber)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%v\t%s\n",
			c.ID, c.ApplicationSlug, c.Name, c.SourceProtocol, c.Target, c.RiskLevel, c.ConfirmationRequired, verStr)
	}
	return tw.Flush()
}

func runRegistryApplications(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("registry apps", flag.ContinueOnError)
	fs.SetOutput(stderr)

	queryStr := fs.String("q", "", "Search query across application name, slug, or description")
	protocol := fs.String("protocol", "", "Filter by protocol: rest or mcp")
	env := fs.String("env", "", "Filter by environment (production, staging, development)")
	status := fs.String("status", "published", "Filter by status: published (default), configured, draft, or all")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	params := url.Values{}
	if strings.TrimSpace(*queryStr) != "" {
		params.Set("q", strings.TrimSpace(*queryStr))
	}
	if strings.TrimSpace(*protocol) != "" {
		params.Set("protocol", strings.ToLower(strings.TrimSpace(*protocol)))
	}
	if strings.TrimSpace(*env) != "" {
		params.Set("environment", strings.ToLower(strings.TrimSpace(*env)))
	}
	if strings.TrimSpace(*status) != "" {
		params.Set("status", strings.ToLower(strings.TrimSpace(*status)))
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	client := newAPIClient(cfg)

	var resp struct {
		Applications []struct {
			ID                       string `json:"id"`
			Name                     string `json:"name"`
			Slug                     string `json:"slug"`
			Environment              string `json:"environment"`
			Status                   string `json:"status"`
			Protocol                 string `json:"protocol"`
			PublishedVersionNumber   *int   `json:"published_version_number,omitempty"`
			EnabledCapabilitiesCount int    `json:"enabled_capabilities_count"`
			TotalCapabilitiesCount   int    `json:"total_capabilities_count"`
		} `json:"applications"`
		Count int `json:"count"`
	}

	if err := client.do(ctx, http.MethodGet, "/v1/registry/applications", params, nil, &resp, true); err != nil {
		return err
	}

	if *asJSON {
		return printJSON(stdout, resp)
	}
	if len(resp.Applications) == 0 {
		fmt.Fprintln(stdout, "No matching applications found in the tenant registry.")
		return nil
	}

	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tSLUG\tPROTOCOL\tENV\tSTATUS\tCAPS (ENABLED/TOTAL)\tVERSION")
	for _, a := range resp.Applications {
		proto := a.Protocol
		if proto == "" {
			proto = "-"
		}
		verStr := "-"
		if a.PublishedVersionNumber != nil {
			verStr = fmt.Sprintf("v%d", *a.PublishedVersionNumber)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\t%s\n",
			a.ID, a.Name, a.Slug, proto, a.Environment, a.Status,
			a.EnabledCapabilitiesCount, a.TotalCapabilitiesCount, verStr)
	}
	return tw.Flush()
}
