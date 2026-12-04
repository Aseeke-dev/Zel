package capability

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidationIssue describes a single field-level JSON Schema validation failure.
type ValidationIssue struct {
	Field   string `json:"field"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
}

type ValidationError struct {
	Issues []ValidationIssue `json:"issues"`
}

func (e *ValidationError) Error() string {
	if len(e.Issues) == 0 {
		return "input validation failed"
	}
	parts := make([]string, 0, len(e.Issues))
	for _, iss := range e.Issues {
		parts = append(parts, fmt.Sprintf("%s: %s", iss.Field, iss.Message))
	}
	return "input validation failed: " + strings.Join(parts, "; ")
}

// SchemaValidationError collects all field-level input validation issues.
type SchemaValidationError struct {
	Issues []ValidationIssue `json:"issues"`
}

func (e *SchemaValidationError) Error() string {
	if len(e.Issues) == 0 {
		return ErrInputValidation.Error()
	}
	parts := make([]string, 0, len(e.Issues))
	for _, iss := range e.Issues {
		parts = append(parts, fmt.Sprintf("%s: %s", iss.Field, iss.Message))
	}
	return fmt.Sprintf("%s: %s", ErrInputValidation.Error(), strings.Join(parts, "; "))
}

func (e *SchemaValidationError) Unwrap() error {
	return ErrInputValidation
}

// ValidateSchemaDefinition verifies that a capability's input_schema is a well-formed JSON Schema object.
func ValidateSchemaDefinition(schema map[string]any) error {
	if len(schema) == 0 {
		return fmt.Errorf("%w: schema cannot be empty", ErrInvalidSchema)
	}
	if rawType, exists := schema["type"]; exists {
		typ, ok := rawType.(string)
		if !ok || typ != "object" {
			return fmt.Errorf("%w: top-level capability input_schema type must be 'object'", ErrInvalidSchema)
		}
	}
	return validateSubschemaDefinition("$", schema)
}

func validateSubschemaDefinition(path string, schema map[string]any) error {
	var schemaType string
	if rawType, exists := schema["type"]; exists {
		typ, ok := rawType.(string)
		if !ok {
			return fmt.Errorf("%w: %s.type must be a string", ErrInvalidSchema, path)
		}
		switch typ {
		case "object", "array", "string", "number", "integer", "boolean", "null":
			schemaType = typ
		default:
			return fmt.Errorf("%w: %s.type %q is not a supported JSON Schema type", ErrInvalidSchema, path, typ)
		}
	}

	if rawReq, exists := schema["required"]; exists {
		switch req := rawReq.(type) {
		case []string:
			// valid
		case []any:
			for i, item := range req {
				if _, ok := item.(string); !ok {
					return fmt.Errorf("%w: %s.required[%d] must be a string", ErrInvalidSchema, path, i)
				}
			}
		default:
			return fmt.Errorf("%w: %s.required must be an array of strings", ErrInvalidSchema, path)
		}
	}

	if rawProps, exists := schema["properties"]; exists {
		props, ok := rawProps.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: %s.properties must be an object", ErrInvalidSchema, path)
		}
		for propName, rawSub := range props {
			subMap, ok := rawSub.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: %s.properties.%s must be a schema object", ErrInvalidSchema, path, propName)
			}
			if err := validateSubschemaDefinition(path+"."+propName, subMap); err != nil {
				return err
			}
		}
	}

	if schemaType == "array" {
		if rawItems, exists := schema["items"]; exists {
			itemMap, ok := rawItems.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: %s.items must be a schema object", ErrInvalidSchema, path)
			}
			if err := validateSubschemaDefinition(path+"[]", itemMap); err != nil {
				return err
			}
		}
	}

	if rawEnum, exists := schema["enum"]; exists {
		switch e := rawEnum.(type) {
		case []any:
			if len(e) == 0 {
				return fmt.Errorf("%w: %s.enum must not be empty", ErrInvalidSchema, path)
			}
		case []string:
			if len(e) == 0 {
				return fmt.Errorf("%w: %s.enum must not be empty", ErrInvalidSchema, path)
			}
		default:
			return fmt.Errorf("%w: %s.enum must be an array", ErrInvalidSchema, path)
		}
	}

	return nil
}

// ValidateInputAgainstSchema validates runtime invocation arguments against a JSON Schema object.
func ValidateInputAgainstSchema(schema map[string]any, input map[string]any) error {
	if len(schema) == 0 {
		return nil
	}
	if input == nil {
		input = map[string]any{}
	}
	var issues []ValidationIssue
	validateObjectValue("$", schema, input, &issues)
	if len(issues) > 0 {
		return &SchemaValidationError{Issues: issues}
	}
	return nil
}

// ValidateInput validates runtime arguments and exposes structured rule diagnostics.
func ValidateInput(schema map[string]any, input map[string]any) error {
	if len(schema) == 0 {
		return nil
	}
	if input == nil {
		input = map[string]any{}
	}
	var issues []ValidationIssue
	validateValue("$", schema, input, &issues)
	if len(issues) > 0 {
		return &ValidationError{Issues: issues}
	}
	return nil
}

func validateValue(path string, schema map[string]any, val any, issues *[]ValidationIssue) {
	if val == nil {
		if nullable, _ := schema["nullable"].(bool); nullable {
			return
		}
		if typ, _ := schema["type"].(string); typ == "null" {
			return
		}
		*issues = append(*issues, ValidationIssue{Field: path, Message: "value cannot be null"})
		return
	}

	if rawEnum, exists := schema["enum"]; exists {
		if !matchesEnum(rawEnum, val) {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "enum", Message: "value is not one of the allowed enum values"})
			return
		}
	}

	typ, _ := schema["type"].(string)
	switch typ {
	case "object":
		obj, ok := val.(map[string]any)
		if !ok {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected object"})
			return
		}
		validateObjectValue(path, schema, obj, issues)

	case "array":
		arr, ok := toAnySlice(val)
		if !ok {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected array"})
			return
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for i, elem := range arr {
				validateValue(fmt.Sprintf("%s[%d]", path, i), itemSchema, elem, issues)
			}
		}

	case "string":
		str, ok := val.(string)
		if !ok {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected string"})
			return
		}
		validateStringConstraints(path, schema, str, issues)

	case "integer":
		num, ok := asFloat64(val)
		if !ok || math.Trunc(num) != num {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected integer"})
			return
		}
		validateNumberConstraints(path, schema, num, issues)

	case "number":
		num, ok := asFloat64(val)
		if !ok {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected number"})
			return
		}
		validateNumberConstraints(path, schema, num, issues)

	case "boolean":
		if _, ok := val.(bool); !ok {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "type", Message: "expected boolean"})
		}
	}
}

func validateObjectValue(path string, schema map[string]any, obj map[string]any, issues *[]ValidationIssue) {
	props, _ := schema["properties"].(map[string]any)

	// Check required properties in deterministic sorted order.
	required := extractRequiredList(schema)
	sort.Strings(required)
	for _, reqField := range required {
		val, exists := obj[reqField]
		if !exists || val == nil {
			*issues = append(*issues, ValidationIssue{
				Field:   joinFieldPath(path, reqField),
				Rule:    "required",
				Message: "is required",
			})
		}
	}

	// Enforce additionalProperties: false if configured.
	if addProps, exists := schema["additionalProperties"]; exists {
		if allow, ok := addProps.(bool); ok && !allow {
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if _, declared := props[k]; !declared {
					*issues = append(*issues, ValidationIssue{
						Field:   joinFieldPath(path, k),
						Rule:    "additionalProperties",
						Message: "unexpected property is not allowed",
					})
				}
			}
		}
	}

	// Validate each declared property present in input.
	propNames := make([]string, 0, len(props))
	for k := range props {
		propNames = append(propNames, k)
	}
	sort.Strings(propNames)
	for _, propName := range propNames {
		val, exists := obj[propName]
		if !exists {
			continue
		}
		propSchema, ok := props[propName].(map[string]any)
		if !ok {
			continue
		}
		validateValue(joinFieldPath(path, propName), propSchema, val, issues)
	}
}

func validateStringConstraints(path string, schema map[string]any, val string, issues *[]ValidationIssue) {
	if minLen, ok := asFloat64(schema["minLength"]); ok && float64(len([]rune(val))) < minLen {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "minLength", Message: fmt.Sprintf("length must be >= %d", int(minLen))})
	}
	if maxLen, ok := asFloat64(schema["maxLength"]); ok && float64(len([]rune(val))) > maxLen {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "maxLength", Message: fmt.Sprintf("length must be <= %d", int(maxLen))})
	}
	if format, _ := schema["format"].(string); format != "" {
		if !validStringFormat(format, val) {
			*issues = append(*issues, ValidationIssue{Field: path, Rule: "format", Message: fmt.Sprintf("must match format %q", format)})
		}
	}
}

func validateNumberConstraints(path string, schema map[string]any, val float64, issues *[]ValidationIssue) {
	if minVal, ok := asFloat64(schema["minimum"]); ok && val < minVal {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "minimum", Message: fmt.Sprintf("must be >= %v", minVal)})
	}
	if maxVal, ok := asFloat64(schema["maximum"]); ok && val > maxVal {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "maximum", Message: fmt.Sprintf("must be <= %v", maxVal)})
	}
	if exMin, ok := asFloat64(schema["exclusiveMinimum"]); ok && val <= exMin {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "exclusiveMinimum", Message: fmt.Sprintf("must be > %v", exMin)})
	}
	if exMax, ok := asFloat64(schema["exclusiveMaximum"]); ok && val >= exMax {
		*issues = append(*issues, ValidationIssue{Field: path, Rule: "exclusiveMaximum", Message: fmt.Sprintf("must be < %v", exMax)})
	}
}

func validStringFormat(format, val string) bool {
	switch format {
	case "date":
		_, err := time.Parse("2006-01-02", val)
		return err == nil
	case "date-time":
		if _, err := time.Parse(time.RFC3339, val); err == nil {
			return true
		}
		_, err := time.Parse(time.RFC3339Nano, val)
		return err == nil
	case "email":
		addr, err := mail.ParseAddress(val)
		return err == nil && addr.Address == val
	case "uri", "url":
		u, err := url.ParseRequestURI(val)
		return err == nil && u.Scheme != "" && u.Host != ""
	case "uuid":
		return uuidRegex.MatchString(val)
	case "ipv4":
		ip := net.ParseIP(val)
		return ip != nil && ip.To4() != nil
	case "ipv6":
		ip := net.ParseIP(val)
		return ip != nil && ip.To4() == nil && strings.Contains(val, ":")
	default:
		return true
	}
}

func extractRequiredList(schema map[string]any) []string {
	switch req := schema["required"].(type) {
	case []string:
		out := make([]string, len(req))
		copy(out, req)
		return out
	case []any:
		out := make([]string, 0, len(req))
		for _, item := range req {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func matchesEnum(rawEnum any, val any) bool {
	switch list := rawEnum.(type) {
	case []string:
		s, ok := val.(string)
		if !ok {
			return false
		}
		for _, candidate := range list {
			if candidate == s {
				return true
			}
		}
	case []any:
		for _, candidate := range list {
			if fmt.Sprintf("%v", candidate) == fmt.Sprintf("%v", val) {
				return true
			}
		}
	}
	return false
}

func asFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case float32:
		f := float64(n)
		return f, !math.IsNaN(f) && !math.IsInf(f, 0)
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func toAnySlice(v any) ([]any, bool) {
	switch s := v.(type) {
	case []any:
		return s, true
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out, true
	default:
		return nil, false
	}
}

func joinFieldPath(base, field string) string {
	if base == "$" {
		return field
	}
	return base + "." + field
}
