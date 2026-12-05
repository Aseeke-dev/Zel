package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"strings"
)

func runAgentsCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zel agents <create|list|token|revoke|grant|ungrant|delegations> [flags]")
	}
	switch args[0] {
	case "create":
		return runAgentsCreateCmd(args[1:])
	case "list":
		return runAgentsListCmd(args[1:])
	case "token":
		return runAgentsTokenCmd(args[1:])
	case "revoke":
		return runAgentsRevokeCmd(args[1:])
	case "grant":
		return runAgentsGrantCmd(args[1:])
	case "ungrant":
		return runAgentsUngrantCmd(args[1:])
	case "delegations":
		return runAgentsDelegationsCmd(args[1:])
	default:
		return fmt.Errorf("unknown agents subcommand %q", args[0])
	}
}

func runAgentsCreateCmd(args []string) error {
	fs := flag.NewFlagSet("agents create", flag.ContinueOnError)
	name := fs.String("name", "", "Agent client name (required)")
	description := fs.String("description", "", "Agent description")
	apps := fs.String("apps", "", "Comma-separated allowed application IDs")
	scopes := fs.String("scopes", "", "Comma-separated agent permission ceiling")
	withToken := fs.Bool("with-token", true, "Issue an initial credential immediately")
	expiresHours := fs.Int("expires-hours", 0, "Credential expiry in hours (0 means no expiry)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: zel agents create --name <name> [--apps app_1,app_2] [--scopes scope1,scope2]")
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"name":                    strings.TrimSpace(*name),
		"description":             strings.TrimSpace(*description),
		"allowed_application_ids": parseCSV(*apps),
		"scopes":                  parseCSV(*scopes),
		"initial_credential":      *withToken,
		"expires_in_hours":        *expiresHours,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode agent creation request: %w", err)
	}
	response, err := doAPIRequest(cfg, "POST", "/v1/agents", bytes.NewReader(body), "application/json")
	if err != nil {
		return err
	}
	var result struct {
		Agent struct {
			ID     string   `json:"id"`
			Name   string   `json:"name"`
			Status string   `json:"status"`
			Scopes []string `json:"scopes"`
		} `json:"agent"`
		Credential *struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(response, &result); err != nil {
		return fmt.Errorf("decode agent creation response: %w", err)
	}
	fmt.Printf("Created agent %s (%s) [status=%s, scopes=%v]\n",
		result.Agent.ID, result.Agent.Name, result.Agent.Status, result.Agent.Scopes)
	if result.Credential != nil {
		fmt.Printf("Credential ID: %s\nAgent Token: %s (save now; shown only once)\n",
			result.Credential.ID, result.Credential.Token)
	}
	return nil
}

func runAgentsListCmd(args []string) error {
	fs := flag.NewFlagSet("agents list", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output raw JSON")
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
	response, err := doAPIRequest(cfg, "GET", "/v1/agents", nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(response))
		return nil
	}
	var result struct {
		Agents []struct {
			ID                    string   `json:"id"`
			Name                  string   `json:"name"`
			Status                string   `json:"status"`
			AllowedApplicationIDs []string `json:"allowed_application_ids"`
			Scopes                []string `json:"scopes"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(response, &result); err != nil {
		return fmt.Errorf("decode agent list response: %w", err)
	}
	if len(result.Agents) == 0 {
		fmt.Println("No agent clients configured.")
		return nil
	}
	for _, agent := range result.Agents {
		fmt.Printf("%-28s  %-22s  status=%-9s  apps=%v  scopes=%v\n",
			agent.ID, agent.Name, agent.Status, agent.AllowedApplicationIDs, agent.Scopes)
	}
	return nil
}

func runAgentsTokenCmd(args []string) error {
	fs := flag.NewFlagSet("agents token", flag.ContinueOnError)
	label := fs.String("label", "cli-minted", "Credential label")
	expiresHours := fs.Int("expires-hours", 0, "Optional expiry in hours")
	agentID, remaining := positionalID(args)
	if err := fs.Parse(remaining); err != nil {
		return err
	}
	agentID, err := agentPositionalID(fs, agentID, "usage: zel agents token <agent_id> [--label <label>] [--expires-hours 720]")
	if err != nil {
		return err
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"label": *label, "expires_in_hours": *expiresHours})
	if err != nil {
		return fmt.Errorf("encode agent credential request: %w", err)
	}
	path := fmt.Sprintf("/v1/agents/%s/credentials", url.PathEscape(agentID))
	response, err := doAPIRequest(cfg, "POST", path, bytes.NewReader(body), "application/json")
	if err != nil {
		return err
	}
	var result struct {
		Credential struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"credential"`
	}
	if err := json.Unmarshal(response, &result); err != nil {
		return fmt.Errorf("decode agent credential response: %w", err)
	}
	fmt.Printf("Issued credential %s for agent %s:\n%s\n", result.Credential.ID, agentID, result.Credential.Token)
	return nil
}

func runAgentsRevokeCmd(args []string) error {
	fs := flag.NewFlagSet("agents revoke", flag.ContinueOnError)
	credentialID := fs.String("cred", "", "Credential ID to revoke instead of the full agent")
	agentID, remaining := positionalID(args)
	if err := fs.Parse(remaining); err != nil {
		return err
	}
	agentID, err := agentPositionalID(fs, agentID, "usage: zel agents revoke <agent_id> [--cred <agk_id>]")
	if err != nil {
		return err
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	if *credentialID != "" {
		path := fmt.Sprintf("/v1/agents/%s/credentials/%s",
			url.PathEscape(agentID), url.PathEscape(strings.TrimSpace(*credentialID)))
		if _, err := doAPIRequest(cfg, "DELETE", path, nil, ""); err != nil {
			return err
		}
		fmt.Printf("Revoked credential %s on agent %s.\n", *credentialID, agentID)
		return nil
	}
	path := fmt.Sprintf("/v1/agents/%s/revoke", url.PathEscape(agentID))
	if _, err := doAPIRequest(cfg, "POST", path, nil, ""); err != nil {
		return err
	}
	fmt.Printf("Revoked agent %s and its active credentials.\n", agentID)
	return nil
}

func runAgentsGrantCmd(args []string) error {
	fs := flag.NewFlagSet("agents grant", flag.ContinueOnError)
	principalID := fs.String("principal", "", "Workspace developer ID to delegate as")
	scopes := fs.String("scopes", "", "Comma-separated delegated scope ceiling")
	agentID, remaining := positionalID(args)
	if err := fs.Parse(remaining); err != nil {
		return err
	}
	agentID, err := agentPositionalID(fs, agentID, "usage: zel agents grant <agent_id> --principal <developer_id> --scopes scope1,scope2")
	if err != nil {
		return err
	}
	if strings.TrimSpace(*principalID) == "" {
		return fmt.Errorf("usage: zel agents grant <agent_id> --principal <developer_id> --scopes scope1,scope2")
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"principal_id": strings.TrimSpace(*principalID),
		"scopes":       parseCSV(*scopes),
	})
	if err != nil {
		return fmt.Errorf("encode agent delegation request: %w", err)
	}
	path := fmt.Sprintf("/v1/agents/%s/delegations", url.PathEscape(agentID))
	if _, err := doAPIRequest(cfg, "POST", path, bytes.NewReader(body), "application/json"); err != nil {
		return err
	}
	fmt.Printf("Granted agent %s delegated access for principal %s.\n", agentID, strings.TrimSpace(*principalID))
	return nil
}

func runAgentsUngrantCmd(args []string) error {
	fs := flag.NewFlagSet("agents ungrant", flag.ContinueOnError)
	principalID := fs.String("principal", "", "Workspace developer ID whose grant to revoke")
	agentID, remaining := positionalID(args)
	if err := fs.Parse(remaining); err != nil {
		return err
	}
	agentID, err := agentPositionalID(fs, agentID, "usage: zel agents ungrant <agent_id> --principal <developer_id>")
	if err != nil {
		return err
	}
	if strings.TrimSpace(*principalID) == "" {
		return fmt.Errorf("usage: zel agents ungrant <agent_id> --principal <developer_id>")
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/agents/%s/delegations/%s",
		url.PathEscape(agentID), url.PathEscape(strings.TrimSpace(*principalID)))
	if _, err := doAPIRequest(cfg, "DELETE", path, nil, ""); err != nil {
		return err
	}
	fmt.Printf("Revoked agent %s delegation for principal %s.\n", agentID, strings.TrimSpace(*principalID))
	return nil
}

func runAgentsDelegationsCmd(args []string) error {
	fs := flag.NewFlagSet("agents delegations", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	agentID, remaining := positionalID(args)
	if err := fs.Parse(remaining); err != nil {
		return err
	}
	agentID, err := agentPositionalID(fs, agentID, "usage: zel agents delegations <agent_id> [--json]")
	if err != nil {
		return err
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/agents/%s/delegations", url.PathEscape(agentID))
	response, err := doAPIRequest(cfg, "GET", path, nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(response))
		return nil
	}
	var result struct {
		Delegations []AgentDelegationOutput `json:"delegations"`
	}
	if err := json.Unmarshal(response, &result); err != nil {
		return fmt.Errorf("decode agent delegation response: %w", err)
	}
	if len(result.Delegations) == 0 {
		fmt.Println("No active delegations.")
		return nil
	}
	for _, grant := range result.Delegations {
		fmt.Printf("%s  scopes=%v  created=%s\n", grant.PrincipalID, grant.Scopes, grant.CreatedAt)
	}
	return nil
}

type AgentDelegationOutput struct {
	PrincipalID string   `json:"principal_id"`
	Scopes      []string `json:"scopes"`
	CreatedAt   string   `json:"created_at"`
}

func positionalID(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func agentPositionalID(fs *flag.FlagSet, initial, usage string) (string, error) {
	if initial != "" {
		if fs.NArg() != 0 {
			return "", fmt.Errorf("%s", usage)
		}
		return initial, nil
	}
	if fs.NArg() != 1 {
		return "", fmt.Errorf("%s", usage)
	}
	return fs.Arg(0), nil
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}
