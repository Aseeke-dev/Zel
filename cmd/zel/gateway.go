package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

func loadCLIConfig() (CLIConfig, error) {
	return loadConfig()
}

func doAPIRequest(cfg CLIConfig, method, path string, body io.Reader, contentType string) ([]byte, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, strings.TrimRight(cfg.APIURL, "/")+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, fmt.Errorf("not authenticated: run `zel init` or set ZEL_API_KEY")
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))

	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed (%s %s): %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 5<<20))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode >= 400 {
		var env apiErrorEnvelope
		if json.Unmarshal(raw, &env) == nil && env.Error.Message != "" {
			if env.Error.RequestID != "" {
				return nil, fmt.Errorf("%s (%s, request_id=%s)", env.Error.Message, env.Error.Code, env.Error.RequestID)
			}
			return nil, fmt.Errorf("%s (%s)", env.Error.Message, env.Error.Code)
		}
		return nil, fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, nil
}

func runExecCmd(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	appSlug := fs.String("app", "", "Application slug (when invoking by capability name)")
	capName := fs.String("cap", "", "Capability name (when invoking by application slug)")
	inputJSON := fs.String("input", "{}", "JSON object of capability input arguments")
	jsonOut := fs.Bool("json", false, "Output raw JSON response")

	var capID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		capID = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if capID == "" && fs.NArg() > 0 {
		capID = fs.Arg(0)
	}
	if capID == "" && (*appSlug == "" || *capName == "") {
		return fmt.Errorf("usage: zel exec <cap_id> [--input '{...}'] [--json]\n   or: zel exec --app <app_slug> --cap <cap_name> [--input '{...}'] [--json]")
	}

	var parsedArgs map[string]any
	if strings.TrimSpace(*inputJSON) != "" {
		if err := json.Unmarshal([]byte(*inputJSON), &parsedArgs); err != nil {
			return fmt.Errorf("invalid --input JSON: %w", err)
		}
	}

	reqBody := map[string]any{"arguments": parsedArgs}
	if capID != "" {
		reqBody["capability_id"] = capID
	} else {
		reqBody["application"] = *appSlug
		reqBody["capability"] = *capName
	}
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	rawResp, err := doAPIRequest(cfg, "POST", "/v1/execute", bytes.NewReader(rawReq), "application/json")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}

	var res struct {
		ExecutionID        string `json:"execution_id"`
		ApplicationSlug    string `json:"application_slug"`
		CapabilityName     string `json:"capability_name"`
		Status             string `json:"status"`
		UpstreamStatusCode *int   `json:"upstream_status_code"`
		LatencyMs          int64  `json:"latency_ms"`
		Output             any    `json:"output"`
	}
	if err := json.Unmarshal(rawResp, &res); err != nil {
		fmt.Println(string(rawResp))
		return nil
	}
	fmt.Printf("Execution:  %s\n", res.ExecutionID)
	fmt.Printf("Capability: %s (%s)\n", res.CapabilityName, res.ApplicationSlug)
	fmt.Printf("Status:     %s (%dms)\n", res.Status, res.LatencyMs)
	if res.UpstreamStatusCode != nil {
		fmt.Printf("HTTP Code:  %d\n", *res.UpstreamStatusCode)
	}
	prettyOut, _ := json.MarshalIndent(res.Output, "", "  ")
	fmt.Printf("Output:\n%s\n", string(prettyOut))
	return nil
}

func runExecutionsCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: zel executions <list|inspect> [flags]")
	}
	switch args[0] {
	case "list":
		return runExecutionsListCmd(args[1:])
	case "inspect", "get":
		return runExecutionsInspectCmd(args[1:])
	default:
		return fmt.Errorf("unknown executions subcommand %q (expected list or inspect)", args[0])
	}
}

func runExecutionsListCmd(args []string) error {
	fs := flag.NewFlagSet("executions list", flag.ContinueOnError)
	appID := fs.String("app", "", "Filter by application ID")
	capID := fs.String("cap", "", "Filter by capability ID")
	status := fs.String("status", "", "Filter by status (succeeded|failed|denied|timed_out|pending_confirmation)")
	mode := fs.String("mode", "", "Filter by mode (live|test)")
	limit := fs.Int("limit", 25, "Max records to return")
	jsonOut := fs.Bool("json", false, "Output raw JSON response")
	if err := fs.Parse(args); err != nil {
		return err
	}
	q := url.Values{}
	if *appID != "" {
		q.Set("application_id", *appID)
	}
	if *capID != "" {
		q.Set("capability_id", *capID)
	}
	if *status != "" {
		q.Set("status", *status)
	}
	if *mode != "" {
		q.Set("mode", *mode)
	}
	if *limit > 0 {
		q.Set("limit", fmt.Sprintf("%d", *limit))
	}
	path := "/v1/executions"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	rawResp, err := doAPIRequest(cfg, "GET", path, nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}
	var payload struct {
		Executions []struct {
			ID                 string `json:"id"`
			ApplicationID      string `json:"application_id"`
			CapabilityID       string `json:"capability_id"`
			Mode               string `json:"mode"`
			Status             string `json:"status"`
			UpstreamStatusCode *int   `json:"upstream_status_code"`
			LatencyMs          int64  `json:"latency_ms"`
			CreatedAt          string `json:"created_at"`
		} `json:"executions"`
	}
	if err := json.Unmarshal(rawResp, &payload); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "EXECUTION ID\tCAPABILITY\tMODE\tSTATUS\tHTTP\tLATENCY\tCREATED AT")
	for _, e := range payload.Executions {
		httpCode := "-"
		if e.UpstreamStatusCode != nil {
			httpCode = fmt.Sprintf("%d", *e.UpstreamStatusCode)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%dms\t%s\n", e.ID, e.CapabilityID, e.Mode, e.Status, httpCode, e.LatencyMs, e.CreatedAt)
	}
	return w.Flush()
}

func runExecutionsInspectCmd(args []string) error {
	fs := flag.NewFlagSet("executions inspect", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output raw JSON response")
	var execID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		execID = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if execID == "" && fs.NArg() > 0 {
		execID = fs.Arg(0)
	}
	if execID == "" {
		return fmt.Errorf("usage: zel executions inspect <exec_id> [--json]")
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		return err
	}
	rawResp, err := doAPIRequest(cfg, "GET", "/v1/executions/"+url.PathEscape(execID), nil, "")
	if err != nil {
		return err
	}
	if *jsonOut {
		fmt.Println(string(rawResp))
		return nil
	}
	var rec map[string]any
	if err := json.Unmarshal(rawResp, &rec); err != nil {
		fmt.Println(string(rawResp))
		return nil
	}
	pretty, _ := json.MarshalIndent(rec, "", "  ")
	fmt.Println(string(pretty))
	return nil
}
