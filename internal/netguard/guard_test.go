package netguard_test

import (
	"context"
	"errors"
	"testing"

	"zel/internal/netguard"
)

func TestValidateOutboundURL(t *testing.T) {
	ctx := context.Background()
	strict := netguard.Options{}

	blockedCases := []struct {
		name string
		url  string
	}{
		{"plain http blocked by default", "http://api.example.com/openapi.json"},
		{"file scheme blocked", "file:///etc/passwd"},
		{"embedded credentials blocked", "https://user:secret@api.example.com/v1"},
		{"localhost blocked", "https://localhost:8080/openapi.yaml"},
		{"loopback ipv4 blocked", "https://127.0.0.1/api"},
		{"cloud metadata ip blocked", "https://169.254.169.254/latest/meta-data/"},
		{"rfc1918 10.x blocked", "https://10.0.1.25/internal"},
		{"rfc1918 192.168.x blocked", "https://192.168.1.1/admin"},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := netguard.ValidateOutboundURL(ctx, tc.url, strict)
			if !errors.Is(err, netguard.ErrUnsafeURL) {
				t.Fatalf("expected ErrUnsafeURL for %q, got %v", tc.url, err)
			}
		})
	}

	// Public IP literal succeeds without external DNS dependency
	if _, err := netguard.ValidateOutboundURL(ctx, "https://8.8.8.8/openapi.json", strict); err != nil {
		t.Fatalf("expected public HTTPS IP to pass, got %v", err)
	}

	// Local dev override allows localhost HTTP
	devOpts := netguard.Options{AllowHTTP: true, AllowPrivateNetworks: true}
	if _, err := netguard.ValidateOutboundURL(ctx, "http://127.0.0.1:9000/openapi.json", devOpts); err != nil {
		t.Fatalf("expected dev options to permit localhost HTTP, got %v", err)
	}
}
