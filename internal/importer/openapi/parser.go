package openapi

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"zel/internal/capability"
	"zel/internal/policy"

	"gopkg.in/yaml.v3"
)

var (
	// ErrInvalidSpec indicates a malformed, unsupported, or unsafe OpenAPI specification.
	ErrInvalidSpec = errors.New("invalid openapi specification")
)

// SecuritySchemeInfo captures discovered authentication schemes from components.securitySchemes.
type SecuritySchemeInfo struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`             // apiKey, http, oauth2, openIdConnect
	Scheme       string   `json:"scheme,omitempty"` // bearer, basic
	In           string   `json:"in,omitempty"`     // header, query, cookie
	ParamName    string   `json:"param_name,omitempty"`
	BearerFormat string   `json:"bearer_format,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
}

// ParseOptions configures OpenAPI ingestion and canonical capability generation.
type ParseOptions struct {
	WorkspaceID   string
	ApplicationID string
	Now           time.Time
}

// ParseResult contains extracted specification metadata and normalized draft capabilities.
type ParseResult struct {
	Title           string                           `json:"title"`
	Version         string                           `json:"version"`
	Description     string                           `json:"description,omitempty"`
	OpenAPIVersion  string                           `json:"openapi_version"`
	BaseURL         string                           `json:"base_url,omitempty"`
	Servers         []string                         `json:"servers,omitempty"`
	SecuritySchemes []SecuritySchemeInfo             `json:"security_schemes,omitempty"`
	Capabilities    []capability.CanonicalCapability `json:"capabilities"`
	Warnings        []string                         `json:"warnings,omitempty"`
}

// ParseDocument parses a JSON or YAML OpenAPI 3.0/3.1 document into canonical capabilities.
func ParseDocument(raw []byte, opts ParseOptions) (ParseResult, error) {
	if len(raw) == 0 {
		return ParseResult{}, fmt.Errorf("%w: document is empty", ErrInvalidSpec)
	}
	if strings.TrimSpace(opts.WorkspaceID) == "" || strings.TrimSpace(opts.ApplicationID) == "" {
		return ParseResult{}, fmt.Errorf("%w: workspace_id and application_id are required", ErrInvalidSpec)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var rootAny any
	if err := yaml.Unmarshal(raw, &rootAny); err != nil {
		return ParseResult{}, fmt.Errorf("%w: failed to parse JSON/YAML: %v", ErrInvalidSpec, err)
	}
	doc, ok := normalizeYAMLValue(rootAny).(map[string]any)
	if !ok || len(doc) == 0 {
		return ParseResult{}, fmt.Errorf("%w: root document must be an object", ErrInvalidSpec)
	}

	oaVersion := strings.TrimSpace(stringField(doc, "openapi"))
	if oaVersion == "" {
		if swaggerVer := strings.TrimSpace(stringField(doc, "swagger")); swaggerVer != "" {
			return ParseResult{}, fmt.Errorf("%w: Swagger %s is not supported; please provide an OpenAPI 3.0 or 3.1 document", ErrInvalidSpec, swaggerVer)
		}
		return ParseResult{}, fmt.Errorf("%w: missing required 'openapi' version field", ErrInvalidSpec)
	}
	if !strings.HasPrefix(oaVersion, "3.0") && !strings.HasPrefix(oaVersion, "3.1") {
		return ParseResult{}, fmt.Errorf("%w: unsupported OpenAPI version %q (expected 3.0.x or 3.1.x)", ErrInvalidSpec, oaVersion)
	}

	infoMap, ok := doc["info"].(map[string]any)
	if !ok {
		return ParseResult{}, fmt.Errorf("%w: missing required 'info' object", ErrInvalidSpec)
	}
	title := strings.TrimSpace(stringField(infoMap, "title"))
	if title == "" {
		return ParseResult{}, fmt.Errorf("%w: missing required 'info.title'", ErrInvalidSpec)
	}

	pathsMap, ok := doc["paths"].(map[string]any)
	if !ok || len(pathsMap) == 0 {
		return ParseResult{}, fmt.Errorf("%w: specification must define at least one entry under 'paths'", ErrInvalidSpec)
	}

	servers := extractServers(doc)
	baseURL := ""
	if len(servers) > 0 {
		baseURL = servers[0]
	}

	resolver := &refResolver{root: doc}
	secSchemes, err := extractSecuritySchemes(doc, resolver)
	if err != nil {
		return ParseResult{}, err
	}
	globalSecurity := extractSecurityRequirements(doc["security"])

	result := ParseResult{
		Title:           title,
		Version:         strings.TrimSpace(stringField(infoMap, "version")),
		Description:     strings.TrimSpace(stringField(infoMap, "description")),
		OpenAPIVersion:  oaVersion,
		BaseURL:         baseURL,
		Servers:         servers,
		SecuritySchemes: secSchemes,
		Capabilities:    make([]capability.CanonicalCapability, 0),
	}

	pathKeys := sortedKeys(pathsMap)
	usedNames := make(map[string]int)
	supportedMethods := []string{"get", "post", "put", "patch", "delete", "head"}

	for _, rawPath := range pathKeys {
		if !strings.HasPrefix(rawPath, "/") {
			result.Warnings = append(result.Warnings, fmt.Sprintf("skipped path %q: must start with '/'", rawPath))
			continue
		}

		pathItem, err := resolver.resolveObject(pathsMap[rawPath], nil)
		if err != nil {
			return ParseResult{}, fmt.Errorf("%w: path %q: %v", ErrInvalidSpec, rawPath, err)
		}
		if pathItem == nil {
			continue
		}

		pathLevelParams, err := extractParameterList(pathItem["parameters"], resolver)
		if err != nil {
			return ParseResult{}, fmt.Errorf("%w: path %q parameters: %v", ErrInvalidSpec, rawPath, err)
		}

		for _, method := range supportedMethods {
			rawOp, exists := pathItem[method]
			if !exists {
				continue
			}
			opMap, err := resolver.resolveObject(rawOp, nil)
			if err != nil {
				return ParseResult{}, fmt.Errorf("%w: %s %s: %v", ErrInvalidSpec, strings.ToUpper(method), rawPath, err)
			}
			if opMap == nil {
				continue
			}

			opParams, err := extractParameterList(opMap["parameters"], resolver)
			if err != nil {
				return ParseResult{}, fmt.Errorf("%w: %s %s parameters: %v", ErrInvalidSpec, strings.ToUpper(method), rawPath, err)
			}
			mergedParams := mergeParameters(pathLevelParams, opParams)

			paramSpecs, inputSchema, err := buildOperationInput(mergedParams, opMap["requestBody"], resolver)
			if err != nil {
				return ParseResult{}, fmt.Errorf("%w: %s %s input schema: %v", ErrInvalidSpec, strings.ToUpper(method), rawPath, err)
			}

			outputSchema, err := extractPrimaryOutputSchema(opMap["responses"], resolver)
			if err != nil {
				return ParseResult{}, fmt.Errorf("%w: %s %s responses: %v", ErrInvalidSpec, strings.ToUpper(method), rawPath, err)
			}

			opSecurity := globalSecurity
			if _, hasOpSec := opMap["security"]; hasOpSec {
				opSecurity = extractSecurityRequirements(opMap["security"])
			}

			rawName := strings.TrimSpace(stringField(opMap, "operationId"))
			if rawName == "" {
				rawName = deriveOperationName(method, rawPath)
			}
			uniqueName := deduplicateCapabilityName(capability.SanitizeCapabilityName(rawName), usedNames)

			desc := strings.TrimSpace(stringField(opMap, "summary"))
			longDesc := strings.TrimSpace(stringField(opMap, "description"))
			if desc == "" {
				desc = longDesc
			} else if longDesc != "" && longDesc != desc {
				desc = desc + " — " + longDesc
			}
			if desc == "" {
				desc = fmt.Sprintf("%s %s", strings.ToUpper(method), rawPath)
			}

			capID, err := newCapabilityID()
			if err != nil {
				return ParseResult{}, err
			}

			normalized, err := capability.NormalizeFromREST(capability.RESTNormalizationInput{
				ID:            capID,
				WorkspaceID:   opts.WorkspaceID,
				ApplicationID: opts.ApplicationID,
				Name:          uniqueName,
				Description:   desc,
				Method:        strings.ToUpper(method),
				Path:          rawPath,
				Parameters:    paramSpecs,
				InputSchema:   inputSchema,
				OutputSchema:  outputSchema,
				Permissions:   opSecurity,
			}, now)
			if err != nil {
				return ParseResult{}, fmt.Errorf("%w: normalize %s %s: %v", ErrInvalidSpec, strings.ToUpper(method), rawPath, err)
			}

			policy.ApplyRiskGuardrails(&normalized)
			result.Capabilities = append(result.Capabilities, normalized)
		}
	}

	if len(result.Capabilities) == 0 {
		return ParseResult{}, fmt.Errorf("%w: no supported HTTP operations (GET, POST, PUT, PATCH, DELETE, HEAD) found in specification", ErrInvalidSpec)
	}

	return result, nil
}

// --- $ref Local JSON Pointer Resolver ---

type refResolver struct {
	root map[string]any
}

func (r *refResolver) resolveObject(raw any, visited map[string]bool) (map[string]any, error) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return nil, nil
	}

	refStr, hasRef := m["$ref"].(string)
	if !hasRef || strings.TrimSpace(refStr) == "" {
		return m, nil
	}
	refStr = strings.TrimSpace(refStr)

	// Block remote/file $ref pointers to prevent SSRF or local file disclosure.
	if !strings.HasPrefix(refStr, "#/") {
		return nil, fmt.Errorf("external or non-local $ref %q is not permitted", refStr)
	}

	if visited == nil {
		visited = make(map[string]bool)
	}
	if visited[refStr] {
		// Break recursive schema cycles cleanly with a generic object schema.
		return map[string]any{"type": "object"}, nil
	}

	nextVisited := make(map[string]bool, len(visited)+1)
	for k, v := range visited {
		nextVisited[k] = v
	}
	nextVisited[refStr] = true

	target, err := lookupJSONPointer(r.root, refStr)
	if err != nil {
		return nil, err
	}
	targetMap, ok := target.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("$ref %q did not resolve to an object", refStr)
	}

	resolvedTarget, err := r.resolveObject(targetMap, nextVisited)
	if err != nil {
		return nil, err
	}

	// Merge any sibling overrides alongside $ref (OpenAPI 3.1 style).
	if len(m) == 1 {
		return resolvedTarget, nil
	}
	merged := make(map[string]any, len(resolvedTarget)+len(m))
	for k, v := range resolvedTarget {
		merged[k] = v
	}
	for k, v := range m {
		if k == "$ref" {
			continue
		}
		merged[k] = v
	}
	return merged, nil
}

func (r *refResolver) resolveSchema(raw any, visited map[string]bool) (map[string]any, error) {
	schemaVisited := visited
	if schema, ok := raw.(map[string]any); ok {
		if refStr, ok := schema["$ref"].(string); ok {
			refStr = strings.TrimSpace(refStr)
			if refStr != "" {
				if visited[refStr] {
					return map[string]any{"type": "object"}, nil
				}
				schemaVisited = make(map[string]bool, len(visited)+1)
				for ref, seen := range visited {
					schemaVisited[ref] = seen
				}
				schemaVisited[refStr] = true
			}
		}
	}

	obj, err := r.resolveObject(raw, visited)
	if err != nil || obj == nil {
		return obj, err
	}

	// Clone so we never mutate shared component definitions.
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		out[k] = v
	}

	// Handle allOf composition by merging properties and required fields.
	if rawAllOf, exists := out["allOf"]; exists {
		if list, ok := rawAllOf.([]any); ok {
			mergedProps := map[string]any{}
			reqSet := map[string]bool{}
			for _, elem := range list {
				sub, err := r.resolveSchema(elem, schemaVisited)
				if err != nil {
					return nil, err
				}
				if subProps, ok := sub["properties"].(map[string]any); ok {
					for pk, pv := range subProps {
						mergedProps[pk] = pv
					}
				}
				for _, reqName := range extractStringSlice(sub["required"]) {
					reqSet[reqName] = true
				}
			}
			delete(out, "allOf")
			if out["type"] == nil {
				out["type"] = "object"
			}
			if len(mergedProps) > 0 {
				existingProps, _ := out["properties"].(map[string]any)
				if existingProps == nil {
					existingProps = map[string]any{}
				}
				for pk, pv := range mergedProps {
					existingProps[pk] = pv
				}
				out["properties"] = existingProps
			}
			for _, existingReq := range extractStringSlice(out["required"]) {
				reqSet[existingReq] = true
			}
			if len(reqSet) > 0 {
				reqs := make([]string, 0, len(reqSet))
				for k := range reqSet {
					reqs = append(reqs, k)
				}
				sort.Strings(reqs)
				out["required"] = reqs
			}
		}
	}

	if rawProps, ok := out["properties"].(map[string]any); ok {
		resolvedProps := make(map[string]any, len(rawProps))
		for k, v := range rawProps {
			sub, err := r.resolveSchema(v, schemaVisited)
			if err != nil {
				return nil, err
			}
			resolvedProps[k] = sub
		}
		out["properties"] = resolvedProps
	}

	if rawItems, exists := out["items"]; exists {
		subItems, err := r.resolveSchema(rawItems, schemaVisited)
		if err != nil {
			return nil, err
		}
		out["items"] = subItems
	}

	// Infer type: object if properties exist without an explicit type.
	if _, hasType := out["type"]; !hasType {
		if _, hasProps := out["properties"]; hasProps {
			out["type"] = "object"
		}
	}

	return out, nil
}

func lookupJSONPointer(root map[string]any, pointer string) (any, error) {
	trimmed := strings.TrimPrefix(pointer, "#/")
	if trimmed == "" {
		return root, nil
	}
	segments := strings.Split(trimmed, "/")
	var curr any = root
	for _, seg := range segments {
		// Unescape RFC 6901 JSON Pointer tokens (~1 -> /, ~0 -> ~)
		unescaped := strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("cannot traverse segment %q in $ref %q", unescaped, pointer)
		}
		next, exists := m[unescaped]
		if !exists {
			return nil, fmt.Errorf("unresolved $ref %q (missing %q)", pointer, unescaped)
		}
		curr = next
	}
	return curr, nil
}

// --- Servers, Parameters, Bodies, Responses & Security Extraction ---

func extractServers(doc map[string]any) []string {
	rawServers, ok := doc["servers"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rawServers))
	for _, item := range rawServers {
		srvMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		rawURL := strings.TrimSpace(stringField(srvMap, "url"))
		if rawURL == "" {
			continue
		}
		if vars, ok := srvMap["variables"].(map[string]any); ok {
			for varName, rawVar := range vars {
				if varMap, ok := rawVar.(map[string]any); ok {
					if defVal := strings.TrimSpace(stringField(varMap, "default")); defVal != "" {
						rawURL = strings.ReplaceAll(rawURL, "{"+varName+"}", defVal)
					}
				}
			}
		}
		out = append(out, strings.TrimRight(rawURL, "/"))
	}
	return out
}

func extractParameterList(raw any, resolver *refResolver) ([]map[string]any, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		paramObj, err := resolver.resolveObject(item, nil)
		if err != nil {
			return nil, err
		}
		if paramObj != nil {
			out = append(out, paramObj)
		}
	}
	return out, nil
}

func mergeParameters(pathParams, opParams []map[string]any) []map[string]any {
	index := make(map[string]int)
	merged := make([]map[string]any, 0, len(pathParams)+len(opParams))

	for _, p := range pathParams {
		key := strings.ToLower(stringField(p, "in")) + ":" + stringField(p, "name")
		index[key] = len(merged)
		merged = append(merged, p)
	}
	for _, p := range opParams {
		key := strings.ToLower(stringField(p, "in")) + ":" + stringField(p, "name")
		if existingIdx, exists := index[key]; exists {
			merged[existingIdx] = p
		} else {
			index[key] = len(merged)
			merged = append(merged, p)
		}
	}
	return merged
}

func buildOperationInput(params []map[string]any, rawReqBody any, resolver *refResolver) ([]capability.ParameterSpec, map[string]any, error) {
	properties := make(map[string]any)
	requiredSet := make(map[string]bool)
	specs := make([]capability.ParameterSpec, 0, len(params))

	for _, p := range params {
		name := strings.TrimSpace(stringField(p, "name"))
		inStr := strings.ToLower(strings.TrimSpace(stringField(p, "in")))
		if name == "" {
			continue
		}

		var loc capability.ParameterLocation
		switch inStr {
		case "path":
			loc = capability.ParamPath
		case "query":
			loc = capability.ParamQuery
		case "header":
			loc = capability.ParamHeader
		default:
			// Ignore cookie parameters in P0
			continue
		}

		req, _ := p["required"].(bool)
		if loc == capability.ParamPath {
			req = true
		}
		desc := strings.TrimSpace(stringField(p, "description"))

		paramSchema, err := resolver.resolveSchema(p["schema"], nil)
		if err != nil {
			return nil, nil, err
		}
		if len(paramSchema) == 0 {
			paramSchema = map[string]any{"type": "string"}
		}
		if desc != "" && stringField(paramSchema, "description") == "" {
			paramSchema["description"] = desc
		}

		var enumVals []any
		if rawEnum, ok := paramSchema["enum"].([]any); ok {
			enumVals = rawEnum
		}

		specs = append(specs, capability.ParameterSpec{
			Name:        name,
			In:          loc,
			Type:        stringField(paramSchema, "type"),
			Description: desc,
			Required:    req,
			Default:     paramSchema["default"],
			Enum:        enumVals,
		})

		properties[name] = paramSchema
		if req {
			requiredSet[name] = true
		}
	}

	if rawReqBody != nil {
		bodyObj, err := resolver.resolveObject(rawReqBody, nil)
		if err != nil {
			return nil, nil, err
		}
		if bodyObj != nil {
			bodyRequired, _ := bodyObj["required"].(bool)
			bodySchema, err := extractJSONMediaSchema(bodyObj["content"], resolver)
			if err != nil {
				return nil, nil, err
			}
			if len(bodySchema) > 0 {
				bodyProps, hasBodyProps := bodySchema["properties"].(map[string]any)
				if hasBodyProps && len(bodyProps) > 0 {
					bodyReqFields := make(map[string]bool)
					for _, rf := range extractStringSlice(bodySchema["required"]) {
						bodyReqFields[rf] = true
					}
					for _, propName := range sortedKeys(bodyProps) {
						propSchema, ok := bodyProps[propName].(map[string]any)
						if !ok {
							continue
						}
						isReq := bodyRequired && bodyReqFields[propName]
						specs = append(specs, capability.ParameterSpec{
							Name:        propName,
							In:          capability.ParamBody,
							Type:        stringField(propSchema, "type"),
							Description: stringField(propSchema, "description"),
							Required:    isReq,
							Default:     propSchema["default"],
						})
						if _, collides := properties[propName]; !collides {
							properties[propName] = propSchema
							if isReq {
								requiredSet[propName] = true
							}
						}
					}
				} else {
					// Non-object request body (e.g. JSON array or scalar) mapped under "body"
					specs = append(specs, capability.ParameterSpec{
						Name:        "body",
						In:          capability.ParamBody,
						Type:        stringField(bodySchema, "type"),
						Description: stringField(bodyObj, "description"),
						Required:    bodyRequired,
					})
					properties["body"] = bodySchema
					if bodyRequired {
						requiredSet["body"] = true
					}
				}
			}
		}
	}

	inputSchema := map[string]any{
		"type":       "object",
		"properties": properties,
	}
	if len(requiredSet) > 0 {
		reqList := make([]string, 0, len(requiredSet))
		for k := range requiredSet {
			reqList = append(reqList, k)
		}
		sort.Strings(reqList)
		inputSchema["required"] = reqList
	}

	return specs, inputSchema, nil
}

func extractPrimaryOutputSchema(rawResponses any, resolver *refResolver) (map[string]any, error) {
	respMap, ok := rawResponses.(map[string]any)
	if !ok || len(respMap) == 0 {
		return nil, nil
	}
	for _, code := range []string{"200", "201", "202", "default"} {
		rawResp, exists := respMap[code]
		if !exists {
			continue
		}
		respObj, err := resolver.resolveObject(rawResp, nil)
		if err != nil {
			return nil, err
		}
		if respObj == nil {
			continue
		}
		schema, err := extractJSONMediaSchema(respObj["content"], resolver)
		if err != nil {
			return nil, err
		}
		if len(schema) > 0 {
			return schema, nil
		}
	}
	return nil, nil
}

func extractJSONMediaSchema(rawContent any, resolver *refResolver) (map[string]any, error) {
	contentMap, ok := rawContent.(map[string]any)
	if !ok || len(contentMap) == 0 {
		return nil, nil
	}

	var mediaObj map[string]any
	if exact, ok := contentMap["application/json"].(map[string]any); ok {
		mediaObj = exact
	} else {
		for _, mediaType := range sortedKeys(contentMap) {
			if strings.Contains(strings.ToLower(mediaType), "json") {
				if candidate, ok := contentMap[mediaType].(map[string]any); ok {
					mediaObj = candidate
					break
				}
			}
		}
	}
	if mediaObj == nil {
		return nil, nil
	}
	return resolver.resolveSchema(mediaObj["schema"], nil)
}

func extractSecuritySchemes(doc map[string]any, resolver *refResolver) ([]SecuritySchemeInfo, error) {
	compMap, ok := doc["components"].(map[string]any)
	if !ok {
		return nil, nil
	}
	schemesMap, ok := compMap["securitySchemes"].(map[string]any)
	if !ok || len(schemesMap) == 0 {
		return nil, nil
	}

	out := make([]SecuritySchemeInfo, 0, len(schemesMap))
	for _, name := range sortedKeys(schemesMap) {
		schemeObj, err := resolver.resolveObject(schemesMap[name], nil)
		if err != nil {
			return nil, fmt.Errorf("%w: securityScheme %q: %v", ErrInvalidSpec, name, err)
		}
		if schemeObj == nil {
			continue
		}

		info := SecuritySchemeInfo{
			Name:         name,
			Type:         stringField(schemeObj, "type"),
			Scheme:       stringField(schemeObj, "scheme"),
			In:           stringField(schemeObj, "in"),
			ParamName:    stringField(schemeObj, "name"),
			BearerFormat: stringField(schemeObj, "bearerFormat"),
		}

		if flows, ok := schemeObj["flows"].(map[string]any); ok {
			scopeSet := make(map[string]bool)
			for _, rawFlow := range flows {
				if flowMap, ok := rawFlow.(map[string]any); ok {
					if scopes, ok := flowMap["scopes"].(map[string]any); ok {
						for s := range scopes {
							scopeSet[s] = true
						}
					}
				}
			}
			for s := range scopeSet {
				info.Scopes = append(info.Scopes, s)
			}
			sort.Strings(info.Scopes)
		}

		out = append(out, info)
	}
	return out, nil
}

func extractSecurityRequirements(rawSec any) []string {
	list, ok := rawSec.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	permSet := make(map[string]bool)
	for _, item := range list {
		reqMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for schemeName, rawScopes := range reqMap {
			scopes := extractStringSlice(rawScopes)
			if len(scopes) == 0 {
				permSet[schemeName] = true
			} else {
				for _, sc := range scopes {
					permSet[sc] = true
				}
			}
		}
	}
	if len(permSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(permSet))
	for p := range permSet {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// --- Helpers ---

func deriveOperationName(method, path string) string {
	clean := strings.Trim(path, "/")
	if clean == "" {
		return strings.ToLower(method) + "_root"
	}
	parts := strings.Split(clean, "/")
	tokens := make([]string, 0, len(parts)+1)
	tokens = append(tokens, strings.ToLower(method))
	for _, p := range parts {
		if strings.HasPrefix(p, "{") && strings.HasSuffix(p, "}") {
			param := strings.TrimSuffix(strings.TrimPrefix(p, "{"), "}")
			tokens = append(tokens, "by_"+param)
		} else {
			tokens = append(tokens, p)
		}
	}
	return strings.Join(tokens, "_")
}

func deduplicateCapabilityName(base string, used map[string]int) string {
	count := used[base]
	used[base] = count + 1
	if count == 0 {
		return base
	}
	suffix := fmt.Sprintf("_%d", count+1)
	if len(base)+len(suffix) > 64 {
		base = base[:64-len(suffix)]
	}
	return base + suffix
}

func normalizeYAMLValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[k] = normalizeYAMLValue(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[fmt.Sprintf("%v", k)] = normalizeYAMLValue(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	default:
		return val
	}
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func extractStringSlice(raw any) []string {
	switch list := raw.(type) {
	case []string:
		out := make([]string, len(list))
		copy(out, list)
		return out
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func newCapabilityID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate capability id: %w", err)
	}
	return "cap_" + hex.EncodeToString(b[:]), nil
}

// ValidateSpecURL ensures a remote OpenAPI document URL is safe to fetch.
func ValidateSpecURL(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed spec_url: %v", ErrInvalidSpec, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%w: spec_url must use https://", ErrInvalidSpec)
	}
	return u, nil
}
