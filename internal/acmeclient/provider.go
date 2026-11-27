package acmeclient

import (
	"context"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
)

// detachedCleanup lets the DNS record cleanup run after Ctrl+C: lego calls
// CleanUp with the same, by then cancelled, context it used for solving.
type detachedCleanup struct {
	challenge.Provider
}

func (p detachedCleanup) CleanUp(ctx context.Context, domain, token, keyAuth string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return p.Provider.CleanUp(ctx, domain, token, keyAuth)
}

// Timeout must be forwarded explicitly, lego detects provider-specific
// propagation timeouts via a type assertion the embedding would hide.
func (p detachedCleanup) Timeout() (timeout, interval time.Duration) {
	if t, ok := p.Provider.(challenge.ProviderTimeout); ok {
		return t.Timeout()
	}
	return dns01.DefaultPropagationTimeout, dns01.DefaultPollingInterval
}
