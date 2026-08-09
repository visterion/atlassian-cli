package transport

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"time"
)

// HostChecker is satisfied by Allowlist; the indirection keeps tests honest.
type HostChecker interface {
	Allows(host string) bool
}

type Options struct {
	Allowlist HostChecker
	Timeout   time.Duration
}

// New builds the single HTTP client every request in atl goes through
// (spec §4.1 invariant). All hardening lives here so it exists exactly once.
func New(opts Options) *http.Client {
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Second
	}
	return &http.Client{
		Timeout: opts.Timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConnsPerHost: 4,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			prev := via[len(via)-1]

			// An unauthenticated request never follows a redirect. Otherwise the
			// "drop the header" exception below would be trivially satisfied and
			// the tenant_info probe would land on the id.atlassian.com login page
			// instead of raising its own error (spec §4.2, §4.5).
			if prev.Header.Get("Authorization") == "" {
				return http.ErrUseLastResponse
			}
			if req.URL.Host != prev.URL.Host {
				req.Header.Del("Authorization")
				if !opts.Allowlist.Allows(req.URL.Hostname()) {
					// Allowed only because the credential no longer travels along.
					// Media/download hosts land here (spec §4.5, V-4).
					return nil
				}
			}
			return nil
		},
	}
}
