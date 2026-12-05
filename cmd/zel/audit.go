package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

func runAuditCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zel audit <list|inspect> [flags]")
	}
	switch args[0] {
	case "list":
		return runAuditListCmd(args[1:])
	case "inspect":
		return runAuditInspectCmd(args[1:])
	default:
		return fmt.Errorf("unknown audit subcommand %q (expected list or inspect)", args[0])
	}
}

func runAuditListCmd(args []string) error {
	fs := flag.NewFlagSet("audit list", flag.ContinueOnError)
	agentID := fs.String("agent", "", "Filter by actor_id (e.g., agt_...)")
	appID := fs.String("app", "", "Filter by application_id")
	capID := fs.String("cap", "", "Filter by capability_id")
	execID := fs.String("exec", "", "Filter by execution_id (exec_...)")
	decision := fs.String("decision", "", "Filter by decision (allow | deny | confirmation_required)")
	eventType := fs.String("event", "", "Filter by event_type (e.g., execution.denied)")
	limit := fs.Int("limit", 30, "Maximum number of audit events to return")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}

	q := url.Values{}
	if strings.TrimSpace(*agentID) != "" {
		q.Set("actor_id", strings.TrimSpace(*agentID))
	}
	if strings.TrimSpace(*appID) != "" {
		q.Set("application_id", strings.TrimSpace(*appID))
	}
	if strings.TrimSpace(*capID) != "" {
		q.Set("capability_id", strings.TrimSpace(*capID))
	}
	if strings.TrimSpace(*execID) != "" {
		q.Set("execution_id", strings.TrimSpace(*execID))
	}
	if strings.TrimSpace(*decision) != "" {
		q.Set("decision", strings.TrimSpace(*decision))
	}
	if strings.TrimSpace(*eventType) != "" {
		q.Set("event_type", strings.TrimSpace(*eventType))
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}

	path := "/v1/audit-events"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}

	rawResp, err := doAPIRequest(cfg, "GET", path, nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}

	var out struct {
		Total       int `json:"total"`
		AuditEvents []struct {
			ID          string  `json:"id"`
			EventType   string  `json:"event_type"`
			Decision    string  `json:"decision"`
			Outcome     string  `json:"outcome"`
			ActorType   string  `json:"actor_type"`
			ActorID     string  `json:"actor_id"`
			ExecutionID *string `json:"execution_id"`
			LatencyMs   int64   `json:"latency_ms"`
			CreatedAt   string  `json:"created_at"`
		} `json:"audit_events"`
	}
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return err
	}
	if len(out.AuditEvents) == 0 {
		fmt.Println("No matching audit events found.")
		return nil
	}

	fmt.Printf("Showing %d of %d audit events:\n", len(out.AuditEvents), out.Total)
	for _, ev := range out.AuditEvents {
		execStr := "-"
		if ev.ExecutionID != nil && *ev.ExecutionID != "" {
			execStr = *ev.ExecutionID
		}
		fmt.Printf("%-26s  %-30s  decision=%-21s  actor=%s:%-22s  exec=%-26s  %dms\n",
			ev.ID, ev.EventType, ev.Decision, ev.ActorType, ev.ActorID, execStr, ev.LatencyMs)
	}
	return nil
}

func runAuditInspectCmd(args []string) error {
	fs := flag.NewFlagSet("audit inspect", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output raw JSON")

	var auditID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		auditID = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if auditID == "" && fs.NArg() > 0 {
		auditID = fs.Arg(0)
	}
	if auditID == "" {
		return fmt.Errorf("usage: zel audit inspect <aud_id> [--json]")
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}

	rawResp, err := doAPIRequest(cfg, "GET", "/v1/audit-events/"+url.PathEscape(auditID), nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}

	var parsed map[string]any
	if err := json.Unmarshal(rawResp, &parsed); err == nil {
		pretty, _ := json.MarshalIndent(parsed, "", "  ")
		fmt.Println(string(pretty))
		return nil
	}
	fmt.Println(string(rawResp))
	return nil
}
