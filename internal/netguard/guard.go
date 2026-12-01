package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrUnsafeURL indicates a URL violated scheme, credential-hygiene, or SSRF network rules.
	ErrUnsafeURL = errors.New("unsafe outbound url")
)

// Options controls outbound URL and network validation behavior.
type Options struct {
	// AllowHTTP permits plain http:// URLs (disabled by default; enable only for local dev/tests).
	AllowHTTP bool
	// AllowPrivateNetworks permits loopback, link-local, and RFC1918 private IPs (disabled by default).
	AllowPrivateNetworks bool
}

// ValidateOutboundURL checks scheme, host syntax, embedded userinfo, and resolved IP addresses.
func ValidateOutboundURL(ctx context.Context, rawURL string, opts Options) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: url cannot be empty", ErrUnsafeURL)
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed url: %v", ErrUnsafeURL, err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "https":
		// always allowed
	case "http":
		if !opts.AllowHTTP {
			return nil, fmt.Errorf("%w: only https:// URLs are permitted", ErrUnsafeURL)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported URL scheme %q", ErrUnsafeURL, parsed.Scheme)
	}

	if parsed.User != nil {
		return nil, fmt.Errorf("%w: credentials must not be embedded in URLs; store them in the Credential Vault", ErrUnsafeURL)
	}

	host := parsed.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrUnsafeURL)
	}

	if !opts.AllowPrivateNetworks {
		lowerHost := strings.ToLower(host)
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || strings.HasSuffix(lowerHost, ".internal") {
			return nil, fmt.Errorf("%w: host %q is blocked by SSRF policy", ErrUnsafeURL, host)
		}

		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if err := checkAddrAllowed(ip); err != nil {
				return nil, err
			}
			return parsed, nil
		}

		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("%w: failed to resolve host %q: %v", ErrUnsafeURL, host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%w: host %q resolved to zero addresses", ErrUnsafeURL, host)
		}
		for _, ipAddr := range ips {
			addr, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok {
				return nil, fmt.Errorf("%w: invalid resolved IP for host %q", ErrUnsafeURL, host)
			}
			if err := checkAddrAllowed(addr.Unmap()); err != nil {
				return nil, err
			}
		}
	}

	return parsed, nil
}

func checkAddrAllowed(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsValid() ||
		addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%w: destination IP %s is in a prohibited network range", ErrUnsafeURL, addr.String())
	}
	return nil
}

// NewSafeHTTPClient returns an http.Client that re-validates resolved IPs at TCP dial time
// to prevent DNS rebinding attacks, and blocks redirects to unsafe destinations.
func NewSafeHTTPClient(opts Options, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          50,
		IdleConnTimeout:       60 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if opts.AllowPrivateNetworks {
				return dialer.DialContext(ctx, network, addr)
			}

			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("%w: resolve %q: %v", ErrUnsafeURL, host, err)
			}
			for _, ipAddr := range ips {
				parsedAddr, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					continue
				}
				parsedAddr = parsedAddr.Unmap()
				if err := checkAddrAllowed(parsedAddr); err != nil {
					return nil, err
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.String(), port))
				if dialErr == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("%w: no allowed IP reachable for %q", ErrUnsafeURL, host)
		},
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: too many redirects", ErrUnsafeURL)
			}
			_, err := ValidateOutboundURL(req.Context(), req.URL.String(), opts)
			return err
		},
	}
}
