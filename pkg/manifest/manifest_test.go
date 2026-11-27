package manifest_test

import (
	"strings"
	"testing"

	"zel/pkg/manifest"
)

func TestParseAndValidate_FullManifest(t *testing.T) {
	raw := []byte(`
apiVersion: platform.example/v1

application:
  name: NexaMarket
  description: AI-powered ecommerce platform

components:
  backend:
    type: compute
    runtime: python
    framework: fastapi

  database:
    type: database
    engine: postgresql

  media:
    type: storage

interfaces:
  - protocol: rest
  - protocol: mcp

capabilities:
  - name: search_products
    description: Search available products
`)

	m, err := manifest.ParseAndValidate(raw)
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}

	if m.Application.Name != "NexaMarket" {
		t.Fatalf("expected application name NexaMarket, got %q", m.Application.Name)
	}
	if m.Application.Version != "0.1.0" {
		t.Fatalf("expected default version 0.1.0, got %q", m.Application.Version)
	}
	if len(m.Components) != 3 {
		t.Fatalf("expected 3 components, got %d", len(m.Components))
	}
	if m.Components["media"].Access != "private" {
		t.Fatalf("expected storage access to default to private, got %q", m.Components["media"].Access)
	}
}

func TestParseAndValidate_DefaultsInterfacesWhenOmitted(t *testing.T) {
	raw := []byte(`
apiVersion: zel.dev/v1
application:
  name: AutoProtocolApp
components:
  api:
    type: compute
    runtime: go
`)

	m, err := manifest.ParseAndValidate(raw)
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}

	if len(m.Interfaces) != 2 || m.Interfaces[0].Protocol != "rest" || m.Interfaces[1].Protocol != "mcp" {
		t.Fatalf("expected interfaces to default to [rest, mcp], got %+v", m.Interfaces)
	}
}

func TestParseAndValidate_ActionableFieldErrors(t *testing.T) {
	raw := []byte(`
apiVersion: unsupported/v9
application:
  name: ""
components:
  db:
    type: database
    engine: mysql
interfaces:
  - protocol: graphql
capabilities:
  - name: BadName
    description: ""
`)

	_, err := manifest.ParseAndValidate(raw)
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}

	msg := err.Error()
	expectedSnippets := []string{
		"apiVersion",
		"application.name",
		"components.db.engine",
		"unsupported database engine \"mysql\"",
		"at least one component with type 'compute' is required",
		"interfaces[0].protocol",
		"capabilities[0].name",
		"capabilities[0].description",
	}
	for _, snippet := range expectedSnippets {
		if !strings.Contains(msg, snippet) {
			t.Fatalf("expected error message to mention %q, got: %s", snippet, msg)
		}
	}
}

func TestParseAndValidate_RejectsUnknownFieldsAndSecrets(t *testing.T) {
	unknownFieldYAML := []byte(`
apiVersion: zel.dev/v1
application:
  name: TypoApp
componets:
  api:
    type: compute
    runtime: python
`)
	if _, err := manifest.ParseAndValidate(unknownFieldYAML); err == nil {
		t.Fatal("expected unknown field 'componets' to fail validation")
	}

	secretYAML := []byte(`
apiVersion: zel.dev/v1
application:
  name: LeakyApp
components:
  api:
    type: compute
    runtime: python
    env:
      DB_PASSWORD: supersecretpassword123
`)
	if _, err := manifest.ParseAndValidate(secretYAML); err == nil {
		t.Fatal("expected inline secret in env to fail validation")
	}
}
