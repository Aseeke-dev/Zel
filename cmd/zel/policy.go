package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"strings"
)

func runPolicyCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zel policy <create|list|delete> [flags]")
	}
	switch args[0] {
	case "create":
		return runPolicyCreateCmd(args[1:])
	case "list":
		return runPolicyListCmd(args[1:])
	case "delete":
		return runPolicyDeleteCmd(args[1:])
	default:
		return fmt.Errorf("unknown policy subcommand %q (expected create, list, or delete)", args[0])
	}
}

func runPolicyCreateCmd(args []string) error {
	fs := flag.NewFlagSet("policy create", flag.ContinueOnError)
	name := fs.String("name", "", "Policy name (required)")
	scope := fs.String("scope", "workspace", "Scope type: workspace | application | capability | agent")
	targetID := fs.String("target", "", "Target application or capability ID")
	agentID := fs.String("agent", "", "Target agent ID (agt_...)")
	effect := fs.String("effect", "allow", "Policy effect: allow | deny")
	scopesCSV := fs.String("scopes", "", "Optional comma-separated allowed scopes")
	requireConfirm := fs.Bool("require-confirm", false, "Force human-in-the-loop confirmation")
	rateLimitRPM := fs.Int("rate-limit-rpm", 0, "Optional per-minute rate limit override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return fmt.Errorf("usage: zel policy create --name <name> --scope <workspace|application|capability|agent> --effect <allow|deny> [--agent agt_...] [--target id]")
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}

	payload := map[string]any{
		"name":                 strings.TrimSpace(*name),
		"scope_type":           strings.TrimSpace(*scope),
		"effect":               strings.TrimSpace(*effect),
		"allowed_scopes":       parseCSV(*scopesCSV),
		"require_confirmation": *requireConfirm,
	}
	if strings.TrimSpace(*targetID) != "" {
		payload["target_id"] = strings.TrimSpace(*targetID)
	}
	if strings.TrimSpace(*agentID) != "" {
		payload["agent_id"] = strings.TrimSpace(*agentID)
	}
	if *rateLimitRPM > 0 {
		payload["rate_limit_rpm"] = *rateLimitRPM
	}

	rawReq, _ := json.Marshal(payload)
	rawResp, err := doAPIRequest(cfg, "POST", "/v1/policies", bytes.NewReader(rawReq), "application/json")
	if err != nil {
		return err
	}

	var out struct {
		Policy struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			ScopeType string `json:"scope_type"`
			Effect    string `json:"effect"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return err
	}
	fmt.Printf("Created policy %s (%s) [scope=%s, effect=%s]\n", out.Policy.ID, out.Policy.Name, out.Policy.ScopeType, out.Policy.Effect)
	return nil
}

func runPolicyListCmd(args []string) error {
	fs := flag.NewFlagSet("policy list", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	rawResp, err := doAPIRequest(cfg, "GET", "/v1/policies", nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}

	var out struct {
		Policies []struct {
			ID                  string  `json:"id"`
			Name                string  `json:"name"`
			ScopeType           string  `json:"scope_type"`
			TargetID            *string `json:"target_id"`
			AgentID             *string `json:"agent_id"`
			Effect              string  `json:"effect"`
			RequireConfirmation bool    `json:"require_confirmation"`
			RateLimitRPM        *int    `json:"rate_limit_rpm"`
			Enabled             bool    `json:"enabled"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return err
	}
	if len(out.Policies) == 0 {
		fmt.Println("No governance policies configured.")
		return nil
	}
	for _, p := range out.Policies {
		target := "-"
		if p.TargetID != nil && *p.TargetID != "" {
			target = *p.TargetID
		}
		agent := "*"
		if p.AgentID != nil && *p.AgentID != "" {
			agent = *p.AgentID
		}
		rpm := "-"
		if p.RateLimitRPM != nil {
			rpm = fmt.Sprintf("%d", *p.RateLimitRPM)
		}
		fmt.Printf("%-26s  %-22s  effect=%-5s  scope=%-11s  target=%-22s  agent=%-22s  confirm=%-5v  rpm=%s\n",
			p.ID, p.Name, p.Effect, p.ScopeType, target, agent, p.RequireConfirmation, rpm)
	}
	return nil
}

func runPolicyDeleteCmd(args []string) error {
	var policyID string
	if len(args) > 0 {
		policyID = strings.TrimSpace(args[0])
	}
	if policyID == "" {
		return fmt.Errorf("usage: zel policy delete <policy_id>")
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	if _, err := doAPIRequest(cfg, "DELETE", "/v1/policies/"+url.PathEscape(policyID), nil, ""); err != nil {
		return err
	}
	fmt.Printf("Deleted policy %s.\n", policyID)
	return nil
}
