package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	namePattern       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$`)
	capabilityPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,62}$`)
	secretValueRegex  = regexp.MustCompile(`(zel_live_[a-zA-Z0-9]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{20,}|sk-[a-zA-Z0-9]{20,})`)
)

// Supported schema and domain constants.
const (
	APIVersionZelV1      = "zel.dev/v1"
	APIVersionExampleV1  = "platform.example/v1"
	ProtocolREST         = "rest"
	ProtocolMCP          = "mcp"
	ComponentCompute     = "compute"
	ComponentDatabase    = "database"
	ComponentStorage     = "storage"
	ComponentWorker      = "worker"
	DatabasePostgreSQL   = "postgresql"
	StorageAccessPrivate = "private"
	StorageAccessPublic  = "public"
)

// FieldError pinpoints a single invalid field inside agent.yaml.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationError aggregates all field-level errors discovered during manifest validation
// so developers can fix every issue in a single pass.
type ValidationError struct {
	Errors []FieldError `json:"errors"`
}

func (v *ValidationError) Error() string {
	if len(v.Errors) == 0 {
		return "manifest validation failed"
	}
	parts := make([]string, 0, len(v.Errors))
	for _, e := range v.Errors {
		parts = append(parts, fmt.Sprintf("%s: %s", e.Field, e.Message))
	}
	return "invalid agent.yaml: " + strings.Join(parts, "; ")
}

// Manifest represents the parsed, normalized structure of an agent.yaml descriptor.
type Manifest struct {
	APIVersion   string                   `yaml:"apiVersion" json:"apiVersion"`
	Application  ApplicationMeta          `yaml:"application" json:"application"`
	Discovery    DiscoverySpec            `yaml:"discovery,omitempty" json:"discovery,omitempty"`
	Components   map[string]ComponentSpec `yaml:"components" json:"components"`
	Interfaces   []InterfaceSpec          `yaml:"interfaces,omitempty" json:"interfaces,omitempty"`
	Capabilities []CapabilitySpec         `yaml:"capabilities,omitempty" json:"capabilities,omitempty"`
}

// ApplicationMeta holds logical application identity and catalog metadata.
type ApplicationMeta struct {
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Version     string   `yaml:"version,omitempty" json:"version,omitempty"`
	Category    string   `yaml:"category,omitempty" json:"category,omitempty"`
	Tags        []string `yaml:"tags,omitempty" json:"tags,omitempty"`
}

// DiscoverySpec controls registry visibility and search indexing behavior.
type DiscoverySpec struct {
	Visibility string `yaml:"visibility,omitempty" json:"visibility,omitempty"`
	Searchable *bool  `yaml:"searchable,omitempty" json:"searchable,omitempty"`
}

// ComponentSpec defines an independently managed resource (compute, database, storage, worker).
type ComponentSpec struct {
	Type        string            `yaml:"type" json:"type"`
	Runtime     string            `yaml:"runtime,omitempty" json:"runtime,omitempty"`
	Framework   string            `yaml:"framework,omitempty" json:"framework,omitempty"`
	Engine      string            `yaml:"engine,omitempty" json:"engine,omitempty"`
	Version     string            `yaml:"version,omitempty" json:"version,omitempty"`
	Access      string            `yaml:"access,omitempty" json:"access,omitempty"`
	MaxSizeMB   int               `yaml:"max_size_mb,omitempty" json:"max_size_mb,omitempty"`
	Port        int               `yaml:"port,omitempty" json:"port,omitempty"`
	Entrypoint  string            `yaml:"entrypoint,omitempty" json:"entrypoint,omitempty"`
	Environment map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
}

// ToConfigMap converts component-specific settings into a JSON-serializable map
// for persistence in PostgreSQL's application_components.config JSONB column.
func (c ComponentSpec) ToConfigMap() map[string]any {
	cfg := make(map[string]any)
	if c.Engine != "" {
		cfg["engine"] = c.Engine
	}
	if c.Version != "" {
		cfg["version"] = c.Version
	}
	if c.Access != "" {
		cfg["access"] = c.Access
	}
	if c.MaxSizeMB > 0 {
		cfg["max_size_mb"] = c.MaxSizeMB
	}
	if c.Port > 0 {
		cfg["port"] = c.Port
	}
	if c.Entrypoint != "" {
		cfg["entrypoint"] = c.Entrypoint
	}
	if len(c.Environment) > 0 {
		cfg["env"] = c.Environment
	}
	return cfg
}

// InterfaceSpec declares an exposed agent or HTTP protocol surface.
type InterfaceSpec struct {
	Protocol      string `yaml:"protocol" json:"protocol"`
	Transport     string `yaml:"transport,omitempty" json:"transport,omitempty"`
	Specification string `yaml:"specification,omitempty" json:"specification,omitempty"`
}

// CapabilitySpec defines an executable operation discoverable by AI agents.
type CapabilitySpec struct {
	Name         string               `yaml:"name" json:"name"`
	Description  string               `yaml:"description" json:"description"`
	InputSchema  string               `yaml:"input_schema,omitempty" json:"input_schema,omitempty"`
	OutputSchema string               `yaml:"output_schema,omitempty" json:"output_schema,omitempty"`
	Access       CapabilityAccessSpec `yaml:"access,omitempty" json:"access,omitempty"`
}

// CapabilityAccessSpec defines authentication, scopes, and human approval rules.
type CapabilityAccessSpec struct {
	Authentication string   `yaml:"authentication,omitempty" json:"authentication,omitempty"`
	Scopes         []string `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	Approval       string   `yaml:"approval,omitempty" json:"approval,omitempty"`
}

// ParseAndValidate decodes raw YAML bytes into a normalized Manifest and enforces
// all schema, component, protocol, and security rules.
func ParseAndValidate(raw []byte) (Manifest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return Manifest{}, &ValidationError{
			Errors: []FieldError{{Field: "manifest", Message: "agent.yaml content cannot be empty"}},
		}
	}

	// Guard against accidentally committed raw credentials or private keys.
	if secretValueRegex.Match(trimmed) {
		return Manifest{}, &ValidationError{
			Errors: []FieldError{{
				Field:   "manifest",
				Message: "inline secrets, API keys, or private keys are forbidden in agent.yaml",
			}},
		}
	}

	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(trimmed))
	dec.KnownFields(true) // Reject misspelled or unsupported YAML keys immediately.

	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return Manifest{}, &ValidationError{
				Errors: []FieldError{{Field: "manifest", Message: "agent.yaml contains no YAML document"}},
			}
		}
		return Manifest{}, &ValidationError{
			Errors: []FieldError{{Field: "yaml", Message: cleanYAMLError(err)}},
		}
	}

	// Ensure the file contains a single YAML document.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, &ValidationError{
			Errors: []FieldError{{Field: "yaml", Message: "agent.yaml must contain a single YAML document"}},
		}
	}

	m.applyDefaults()

	if errs := m.Validate(); len(errs) > 0 {
		return Manifest{}, &ValidationError{Errors: errs}
	}

	return m, nil
}

func (m *Manifest) applyDefaults() {
	m.APIVersion = strings.TrimSpace(m.APIVersion)
	m.Application.Name = strings.TrimSpace(m.Application.Name)
	m.Application.Description = strings.TrimSpace(m.Application.Description)
	m.Application.Version = strings.TrimSpace(m.Application.Version)
	if m.Application.Version == "" {
		m.Application.Version = "0.1.0"
	}

	m.Discovery.Visibility = strings.ToLower(strings.TrimSpace(m.Discovery.Visibility))
	if m.Discovery.Visibility == "" {
		m.Discovery.Visibility = "private"
	}

	// Normalize component attributes and apply safe defaults.
	for name, comp := range m.Components {
		comp.Type = strings.ToLower(strings.TrimSpace(comp.Type))
		comp.Runtime = strings.ToLower(strings.TrimSpace(comp.Runtime))
		comp.Framework = strings.ToLower(strings.TrimSpace(comp.Framework))
		comp.Engine = strings.ToLower(strings.TrimSpace(comp.Engine))
		comp.Access = strings.ToLower(strings.TrimSpace(comp.Access))
		if comp.Type == ComponentStorage && comp.Access == "" {
			comp.Access = StorageAccessPrivate
		}
		m.Components[name] = comp
	}

	// Default interfaces to both REST and MCP when omitted so developers get
	// dual protocol exposure automatically without boilerplate.
	if len(m.Interfaces) == 0 {
		m.Interfaces = []InterfaceSpec{
			{Protocol: ProtocolREST},
			{Protocol: ProtocolMCP},
		}
	} else {
		for i := range m.Interfaces {
			m.Interfaces[i].Protocol = strings.ToLower(strings.TrimSpace(m.Interfaces[i].Protocol))
			m.Interfaces[i].Transport = strings.ToLower(strings.TrimSpace(m.Interfaces[i].Transport))
			m.Interfaces[i].Specification = strings.TrimSpace(m.Interfaces[i].Specification)
		}
	}

	for i := range m.Capabilities {
		m.Capabilities[i].Name = strings.TrimSpace(m.Capabilities[i].Name)
		m.Capabilities[i].Description = strings.TrimSpace(m.Capabilities[i].Description)
		m.Capabilities[i].Access.Authentication = strings.ToLower(strings.TrimSpace(m.Capabilities[i].Access.Authentication))
		if m.Capabilities[i].Access.Authentication == "" {
			m.Capabilities[i].Access.Authentication = "none"
		}
		m.Capabilities[i].Access.Approval = strings.ToLower(strings.TrimSpace(m.Capabilities[i].Access.Approval))
		if m.Capabilities[i].Access.Approval == "" {
			m.Capabilities[i].Access.Approval = "none"
		}
	}
}

// Validate checks every section of the normalized Manifest and returns all field-level errors.
func (m Manifest) Validate() []FieldError {
	var errs []FieldError

	// 1. Validate apiVersion
	if m.APIVersion == "" {
		errs = append(errs, FieldError{Field: "apiVersion", Message: "apiVersion is required (e.g., zel.dev/v1)"})
	} else if m.APIVersion != APIVersionZelV1 && m.APIVersion != APIVersionExampleV1 {
		errs = append(errs, FieldError{
			Field:   "apiVersion",
			Message: fmt.Sprintf("unsupported apiVersion %q; supported: %s, %s", m.APIVersion, APIVersionZelV1, APIVersionExampleV1),
		})
	}

	// 2. Validate application metadata
	if m.Application.Name == "" {
		errs = append(errs, FieldError{Field: "application.name", Message: "application name is required"})
	} else if !namePattern.MatchString(m.Application.Name) {
		errs = append(errs, FieldError{
			Field:   "application.name",
			Message: "must be 2-63 characters using letters, numbers, dots, underscores, or hyphens",
		})
	}

	if m.Discovery.Visibility != "public" && m.Discovery.Visibility != "private" && m.Discovery.Visibility != "unlisted" {
		errs = append(errs, FieldError{
			Field:   "discovery.visibility",
			Message: fmt.Sprintf("unsupported visibility %q; supported: public, private, unlisted", m.Discovery.Visibility),
		})
	}

	// 3. Validate components in deterministic sorted key order
	if len(m.Components) == 0 {
		errs = append(errs, FieldError{Field: "components", Message: "at least one component (such as backend compute) is required"})
	} else {
		compNames := make([]string, 0, len(m.Components))
		for k := range m.Components {
			compNames = append(compNames, k)
		}
		sort.Strings(compNames)

		hasCompute := false
		for _, compName := range compNames {
			comp := m.Components[compName]
			prefix := "components." + compName

			if !namePattern.MatchString(compName) {
				errs = append(errs, FieldError{
					Field:   prefix,
					Message: "component key must be 2-63 alphanumeric characters, dots, underscores, or hyphens",
				})
			}

			switch comp.Type {
			case ComponentCompute, ComponentWorker:
				if comp.Type == ComponentCompute {
					hasCompute = true
				}
				if comp.Runtime == "" {
					errs = append(errs, FieldError{
						Field:   prefix + ".runtime",
						Message: "runtime is required for compute/worker components (supported: python, node, go, rust)",
					})
				} else if !isSupportedRuntime(comp.Runtime) {
					errs = append(errs, FieldError{
						Field:   prefix + ".runtime",
						Message: fmt.Sprintf("unsupported runtime %q; supported: python, node, go, rust", comp.Runtime),
					})
				}
				if comp.Port < 0 || comp.Port > 65535 {
					errs = append(errs, FieldError{
						Field:   prefix + ".port",
						Message: "port must be between 1 and 65535",
					})
				}

			case ComponentDatabase:
				if comp.Engine == "" {
					errs = append(errs, FieldError{
						Field:   prefix + ".engine",
						Message: "database engine is required (supported: postgresql)",
					})
				} else if comp.Engine != DatabasePostgreSQL {
					errs = append(errs, FieldError{
						Field:   prefix + ".engine",
						Message: fmt.Sprintf("unsupported database engine %q; MVP supports only postgresql", comp.Engine),
					})
				}

			case ComponentStorage:
				if comp.Access != StorageAccessPrivate && comp.Access != StorageAccessPublic {
					errs = append(errs, FieldError{
						Field:   prefix + ".access",
						Message: fmt.Sprintf("unsupported storage access %q; supported: private, public", comp.Access),
					})
				}
				if comp.MaxSizeMB < 0 {
					errs = append(errs, FieldError{
						Field:   prefix + ".max_size_mb",
						Message: "max_size_mb cannot be negative",
					})
				}

			case "":
				errs = append(errs, FieldError{
					Field:   prefix + ".type",
					Message: "component type is required (supported: compute, database, storage, worker)",
				})

			default:
				errs = append(errs, FieldError{
					Field:   prefix + ".type",
					Message: fmt.Sprintf("unsupported component type %q; supported: compute, database, storage, worker", comp.Type),
				})
			}

			// Reject secret-looking environment variable keys with inline values.
			for envKey, envVal := range comp.Environment {
				upperKey := strings.ToUpper(envKey)
				if strings.TrimSpace(envVal) != "" && looksLikeSecretKey(upperKey) {
					errs = append(errs, FieldError{
						Field:   prefix + ".env." + envKey,
						Message: "inline secrets are forbidden in agent.yaml; inject secrets via platform bindings",
					})
				}
			}
		}

		if !hasCompute {
			errs = append(errs, FieldError{
				Field:   "components",
				Message: "at least one component with type 'compute' is required",
			})
		}
	}

	// 4. Validate interfaces
	seenProtocols := make(map[string]bool)
	for i, iface := range m.Interfaces {
		prefix := fmt.Sprintf("interfaces[%d]", i)
		if iface.Protocol == "" {
			errs = append(errs, FieldError{
				Field:   prefix + ".protocol",
				Message: "protocol is required (supported: rest, mcp)",
			})
			continue
		}
		if iface.Protocol != ProtocolREST && iface.Protocol != ProtocolMCP {
			errs = append(errs, FieldError{
				Field:   prefix + ".protocol",
				Message: fmt.Sprintf("unsupported protocol %q; supported: rest, mcp", iface.Protocol),
			})
			continue
		}
		if seenProtocols[iface.Protocol] {
			errs = append(errs, FieldError{
				Field:   prefix + ".protocol",
				Message: fmt.Sprintf("duplicate protocol %q declared", iface.Protocol),
			})
		}
		seenProtocols[iface.Protocol] = true
	}

	// 5. Validate capabilities
	seenCaps := make(map[string]bool)
	for i, cap := range m.Capabilities {
		prefix := fmt.Sprintf("capabilities[%d]", i)
		if cap.Name == "" {
			errs = append(errs, FieldError{
				Field:   prefix + ".name",
				Message: "capability name is required",
			})
		} else if !capabilityPattern.MatchString(cap.Name) {
			errs = append(errs, FieldError{
				Field:   prefix + ".name",
				Message: "capability name must be lowercase snake_case (e.g., search_products)",
			})
		} else if seenCaps[cap.Name] {
			errs = append(errs, FieldError{
				Field:   prefix + ".name",
				Message: fmt.Sprintf("duplicate capability name %q", cap.Name),
			})
		}
		if cap.Name != "" {
			seenCaps[cap.Name] = true
		}

		if cap.Description == "" {
			errs = append(errs, FieldError{
				Field:   prefix + ".description",
				Message: "capability description is required so agents can discover its purpose",
			})
		}

		if cap.Access.Authentication != "none" && cap.Access.Authentication != "oauth2" && cap.Access.Authentication != "api_key" {
			errs = append(errs, FieldError{
				Field:   prefix + ".access.authentication",
				Message: fmt.Sprintf("unsupported authentication %q; supported: none, oauth2, api_key", cap.Access.Authentication),
			})
		}

		if cap.Access.Approval != "none" && cap.Access.Approval != "conditional" && cap.Access.Approval != "always" {
			errs = append(errs, FieldError{
				Field:   prefix + ".access.approval",
				Message: fmt.Sprintf("unsupported approval mode %q; supported: none, conditional, always", cap.Access.Approval),
			})
		}
	}

	return errs
}

func isSupportedRuntime(rt string) bool {
	switch rt {
	case "python", "node", "go", "rust":
		return true
	default:
		return false
	}
}

func looksLikeSecretKey(upperKey string) bool {
	return strings.Contains(upperKey, "PASSWORD") ||
		strings.Contains(upperKey, "SECRET") ||
		strings.Contains(upperKey, "PRIVATE_KEY") ||
		strings.Contains(upperKey, "API_KEY") ||
		strings.Contains(upperKey, "ACCESS_TOKEN")
}

func cleanYAMLError(err error) string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "yaml: ")
	return msg
}
