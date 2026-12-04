package capability

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	// ErrInvalidCapability indicates a malformed capability definition or execution mapping.
	ErrInvalidCapability = errors.New("invalid capability")
	// ErrInvalidSchema indicates an invalid JSON Schema definition.
	ErrInvalidSchema = errors.New("invalid json schema")
	// ErrInputValidation indicates runtime arguments failed input_schema validation.
	ErrInputValidation = errors.New("input validation failed")
)

// capabilityNameRegex enforces MCP-compatible tool identifiers (1-64 chars, letters, digits, _, -).
var capabilityNameRegex = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

// SourceProtocol identifies the upstream protocol backing a capability.
type SourceProtocol string

const (
	ProtocolREST SourceProtocol = "rest"
	ProtocolMCP  SourceProtocol = "mcp"
)

func (p SourceProtocol) IsValid() bool {
	return p == ProtocolREST || p == ProtocolMCP
}

// RiskLevel classifies potential operational or financial impact.
type RiskLevel string

const (
	RiskLow    RiskLevel = "low"
	RiskMedium RiskLevel = "medium"
	RiskHigh   RiskLevel = "high"
)

const (
	DefaultTimeoutMs = 15000
	MinTimeoutMs     = 100
	MaxTimeoutMs     = 60000
)

func (r RiskLevel) IsValid() bool {
	return r == RiskLow || r == RiskMedium || r == RiskHigh
}

// CapabilityStatus tracks developer review and publication readiness.
type CapabilityStatus string

const (
	StatusDraft    CapabilityStatus = "draft"
	StatusApproved CapabilityStatus = "approved"
	StatusDisabled CapabilityStatus = "disabled"
)

func (s CapabilityStatus) IsValid() bool {
	return s == StatusDraft || s == StatusApproved || s == StatusDisabled
}

// ParameterLocation specifies where a canonical input argument maps on the upstream request.
type ParameterLocation string

const (
	ParamPath     ParameterLocation = "path"
	ParamQuery    ParameterLocation = "query"
	ParamHeader   ParameterLocation = "header"
	ParamBody     ParameterLocation = "body"
	ParamArgument ParameterLocation = "argument"
)

// ParameterSpec describes how a single input property maps to an upstream parameter or MCP argument.
type ParameterSpec struct {
	Name        string            `json:"name"`
	In          ParameterLocation `json:"in"`
	Type        string            `json:"type,omitempty"`
	Description string            `json:"description,omitempty"`
	Required    bool              `json:"required,omitempty"`
	Default     any               `json:"default,omitempty"`
	Enum        []any             `json:"enum,omitempty"`
}

// TimeoutPolicy defines bounded execution timeouts and retry safety for an upstream call.
type TimeoutPolicy struct {
	RequestTimeoutMs int  `json:"request_timeout_ms"`
	Retryable        bool `json:"retryable"`
}

// DefaultTimeoutPolicy returns safe defaults (15s timeout, retries disabled to prevent duplicate side effects).
func DefaultTimeoutPolicy() TimeoutPolicy {
	return TimeoutPolicy{
		RequestTimeoutMs: 15000,
		Retryable:        false,
	}
}

// ExecutionMapping binds a canonical capability to either a REST endpoint or an upstream MCP tool.
type ExecutionMapping struct {
	SourceProtocol SourceProtocol `json:"source_protocol"`

	// REST-specific upstream mapping fields
	Method       string            `json:"method,omitempty"`
	Path         string            `json:"path,omitempty"`
	ContentType  string            `json:"content_type,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	ResponsePath string            `json:"response_path,omitempty"`

	// MCP-specific upstream mapping fields
	MCPToolName        string `json:"mcp_tool_name,omitempty"`
	MCPServerTransport string `json:"mcp_server_transport,omitempty"`
	ReadOnlyHint       *bool  `json:"read_only_hint,omitempty"`

	// Normalized parameter bindings and timeout policy
	Parameters []ParameterSpec `json:"parameters,omitempty"`
	Timeout    TimeoutPolicy   `json:"timeout"`
}

// CanonicalCapability is Zel's protocol-independent representation of an exposed business operation.
type CanonicalCapability struct {
	ID                   string           `json:"id"`
	WorkspaceID          string           `json:"workspace_id"`
	ApplicationID        string           `json:"application_id"`
	VersionID            string           `json:"version_id,omitempty"`
	Name                 string           `json:"name"`
	Description          string           `json:"description"`
	SourceProtocol       SourceProtocol   `json:"source_protocol"`
	ExecutionMapping     ExecutionMapping `json:"execution_mapping"`
	InputSchema          map[string]any   `json:"input_schema"`
	OutputSchema         map[string]any   `json:"output_schema,omitempty"`
	RequiredPermissions  []string         `json:"required_permissions"`
	RiskLevel            RiskLevel        `json:"risk_level"`
	ConfirmationRequired bool             `json:"confirmation_required"`
	TimeoutMs            int              `json:"timeout_ms"`
	RateLimitRPM         *int             `json:"rate_limit_rpm,omitempty"`
	Enabled              bool             `json:"enabled"`
	Status               CapabilityStatus `json:"status"`
	CreatedAt            time.Time        `json:"created_at"`
	UpdatedAt            time.Time        `json:"updated_at"`
}

// AgentToolDescriptor is the sanitized, agent-facing projection of an enabled capability.
// It intentionally excludes execution_mapping, internal IDs, and credential references.
type AgentToolDescriptor struct {
	Name                 string         `json:"name"`
	Description          string         `json:"description"`
	InputSchema          map[string]any `json:"inputSchema"`
	RiskLevel            RiskLevel      `json:"risk_level"`
	ConfirmationRequired bool           `json:"confirmation_required"`
}

// ToAgentTool returns a sanitized tool definition safe to expose on agent discovery endpoints.
func (c CanonicalCapability) ToAgentTool() AgentToolDescriptor {
	schema := c.InputSchema
	if len(schema) == 0 {
		schema = DefaultEmptyObjectSchema()
	}
	return AgentToolDescriptor{
		Name:                 c.Name,
		Description:          c.Description,
		InputSchema:          schema,
		RiskLevel:            c.RiskLevel,
		ConfirmationRequired: c.ConfirmationRequired,
	}
}

// DefaultEmptyObjectSchema returns a valid JSON Schema accepting an empty JSON object.
func DefaultEmptyObjectSchema() map[string]any {
	return map[string]any{
		"type":       "object",
		"properties": map[string]any{},
	}
}

// Validate verifies structural, schema, and protocol-mapping invariants on CanonicalCapability.
func (c CanonicalCapability) Validate() error {
	if !capabilityNameRegex.MatchString(c.Name) {
		return fmt.Errorf("%w: capability name %q must start with a letter and contain 1-64 alphanumeric, underscore, or hyphen characters", ErrInvalidCapability, c.Name)
	}
	if !c.SourceProtocol.IsValid() {
		return fmt.Errorf("%w: unsupported source_protocol %q", ErrInvalidCapability, c.SourceProtocol)
	}
	if !c.RiskLevel.IsValid() {
		return fmt.Errorf("%w: invalid risk_level %q", ErrInvalidCapability, c.RiskLevel)
	}
	if !c.Status.IsValid() {
		return fmt.Errorf("%w: invalid status %q", ErrInvalidCapability, c.Status)
	}
	if c.Enabled && c.Status != StatusApproved {
		return fmt.Errorf("%w: capability cannot be enabled while status is %q (must be approved)", ErrInvalidCapability, c.Status)
	}
	if err := c.ExecutionMapping.Validate(c.SourceProtocol); err != nil {
		return err
	}
	if len(c.InputSchema) > 0 {
		if err := ValidateSchemaDefinition(c.InputSchema); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks that ExecutionMapping matches the capability's SourceProtocol.
func (m ExecutionMapping) Validate(expectedProtocol SourceProtocol) error {
	if m.SourceProtocol != "" && m.SourceProtocol != expectedProtocol {
		return fmt.Errorf("%w: execution_mapping.source_protocol %q does not match %q", ErrInvalidCapability, m.SourceProtocol, expectedProtocol)
	}
	if m.Timeout.RequestTimeoutMs < 0 || m.Timeout.RequestTimeoutMs > 120000 {
		return fmt.Errorf("%w: request_timeout_ms must be between 0 and 120000", ErrInvalidCapability)
	}

	switch expectedProtocol {
	case ProtocolREST:
		method := strings.ToUpper(strings.TrimSpace(m.Method))
		switch method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD":
		default:
			return fmt.Errorf("%w: invalid HTTP method %q in REST execution mapping", ErrInvalidCapability, m.Method)
		}
		if strings.TrimSpace(m.Path) == "" || !strings.HasPrefix(m.Path, "/") {
			return fmt.Errorf("%w: REST execution mapping requires a path starting with '/'", ErrInvalidCapability)
		}
	case ProtocolMCP:
		if strings.TrimSpace(m.MCPToolName) == "" {
			return fmt.Errorf("%w: MCP execution mapping requires mcp_tool_name", ErrInvalidCapability)
		}
	}
	return nil
}

// RESTNormalizationInput captures extracted OpenAPI operation metadata before normalization.
type RESTNormalizationInput struct {
	ID            string
	WorkspaceID   string
	ApplicationID string
	Name          string
	Description   string
	Method        string
	Path          string
	ContentType   string
	Parameters    []ParameterSpec
	InputSchema   map[string]any
	OutputSchema  map[string]any
	Permissions   []string
}

// NormalizeFromREST converts an extracted REST/OpenAPI operation into a safe-by-default draft capability.
func NormalizeFromREST(in RESTNormalizationInput, now time.Time) (CanonicalCapability, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	risk, confirm := ClassifyRESTRisk(method, in.Path)

	schema := in.InputSchema
	if len(schema) == 0 {
		schema = DefaultEmptyObjectSchema()
	}
	perms := in.Permissions
	if perms == nil {
		perms = []string{}
	}
	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" && (method == "POST" || method == "PUT" || method == "PATCH") {
		contentType = "application/json"
	}

	timeout := DefaultTimeoutPolicy()
	timeout.Retryable = (method == "GET" || method == "HEAD")

	cap := CanonicalCapability{
		ID:             in.ID,
		WorkspaceID:    in.WorkspaceID,
		ApplicationID:  in.ApplicationID,
		Name:           SanitizeCapabilityName(in.Name),
		Description:    strings.TrimSpace(in.Description),
		SourceProtocol: ProtocolREST,
		ExecutionMapping: ExecutionMapping{
			SourceProtocol: ProtocolREST,
			Method:         method,
			Path:           strings.TrimSpace(in.Path),
			ContentType:    contentType,
			Parameters:     in.Parameters,
			Timeout:        timeout,
		},
		InputSchema:          schema,
		OutputSchema:         in.OutputSchema,
		RequiredPermissions:  perms,
		RiskLevel:            risk,
		ConfirmationRequired: confirm,
		TimeoutMs:            DefaultTimeoutMs,
		Enabled:              false,
		Status:               StatusDraft,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := cap.Validate(); err != nil {
		return CanonicalCapability{}, err
	}
	return cap, nil
}

// MCPNormalizationInput captures a discovered upstream MCP tool definition before normalization.
type MCPNormalizationInput struct {
	ID            string
	WorkspaceID   string
	ApplicationID string
	Transport     string
	ToolName      string
	Description   string
	InputSchema   map[string]any
}

// NormalizeFromMCP converts an upstream MCP tool into a safe-by-default draft CanonicalCapability.
func NormalizeFromMCP(in MCPNormalizationInput, now time.Time) (CanonicalCapability, error) {
	toolName := strings.TrimSpace(in.ToolName)
	risk, confirm := ClassifyNameRisk(toolName)

	schema := in.InputSchema
	if len(schema) == 0 {
		schema = DefaultEmptyObjectSchema()
	}

	params := extractParametersFromSchema(schema)

	cap := CanonicalCapability{
		ID:             in.ID,
		WorkspaceID:    in.WorkspaceID,
		ApplicationID:  in.ApplicationID,
		Name:           SanitizeCapabilityName(toolName),
		Description:    strings.TrimSpace(in.Description),
		SourceProtocol: ProtocolMCP,
		ExecutionMapping: ExecutionMapping{
			SourceProtocol:     ProtocolMCP,
			MCPToolName:        toolName,
			MCPServerTransport: strings.TrimSpace(in.Transport),
			Parameters:         params,
			Timeout:            DefaultTimeoutPolicy(),
		},
		InputSchema:          schema,
		RequiredPermissions:  []string{},
		RiskLevel:            risk,
		ConfirmationRequired: confirm,
		TimeoutMs:            DefaultTimeoutMs,
		Enabled:              false,
		Status:               StatusDraft,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if err := cap.Validate(); err != nil {
		return CanonicalCapability{}, err
	}
	return cap, nil
}

// ClassifyRESTRisk assigns baseline risk and confirmation policy from HTTP method and path semantics.
func ClassifyRESTRisk(method, path string) (RiskLevel, bool) {
	upper := strings.ToUpper(strings.TrimSpace(method))
	switch upper {
	case "GET", "HEAD":
		return RiskLow, false
	case "DELETE":
		return RiskHigh, true
	case "POST", "PUT", "PATCH":
		risk, confirm := ClassifyNameRisk(path)
		if risk == RiskHigh {
			return RiskHigh, true
		}
		return RiskMedium, confirm
	default:
		return RiskMedium, false
	}
}

// ClassifyNameRisk inspects operation or tool names for high-impact financial/destructive verbs.
func ClassifyNameRisk(identifier string) (RiskLevel, bool) {
	lower := strings.ToLower(identifier)
	highImpactTokens := []string{
		"delete", "remove", "destroy", "drop",
		"refund", "transfer", "charge", "payout", "payment",
		"revoke", "grant", "role", "permission",
	}
	for _, tok := range highImpactTokens {
		if strings.Contains(lower, tok) {
			return RiskHigh, true
		}
	}
	mutatingTokens := []string{"create", "update", "write", "set", "book", "order", "cancel", "send"}
	for _, tok := range mutatingTokens {
		if strings.Contains(lower, tok) {
			return RiskMedium, false
		}
	}
	return RiskLow, false
}

// SanitizeCapabilityName normalizes arbitrary operation IDs or paths into valid tool identifiers.
func SanitizeCapabilityName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "unnamed_capability"
	}
	var b strings.Builder
	for i, r := range s {
		isLetter := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		if i == 0 && !isLetter {
			b.WriteByte('c')
			b.WriteByte('_')
		}
		if isLetter || isDigit || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return b.String()
}

func extractParametersFromSchema(schema map[string]any) []ParameterSpec {
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return nil
	}
	reqSet := make(map[string]bool)
	if reqList, ok := schema["required"].([]any); ok {
		for _, item := range reqList {
			if name, ok := item.(string); ok {
				reqSet[name] = true
			}
		}
	} else if reqStrings, ok := schema["required"].([]string); ok {
		for _, name := range reqStrings {
			reqSet[name] = true
		}
	}

	params := make([]ParameterSpec, 0, len(props))
	for name, rawProp := range props {
		propMap, ok := rawProp.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := propMap["type"].(string)
		desc, _ := propMap["description"].(string)
		params = append(params, ParameterSpec{
			Name:        name,
			In:          ParamArgument,
			Type:        typ,
			Description: desc,
			Required:    reqSet[name],
		})
	}
	return params
}
