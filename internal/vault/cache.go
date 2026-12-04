package vault

import (
	"strings"
	"sync"
	"time"
)

const DefaultCacheTTL = 30 * time.Second

type cachedCredentialEntry struct {
	cred      DecryptedCredential
	expiresAt time.Time
}

type credentialCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[string]cachedCredentialEntry
	nowFn   func() time.Time
}

func newCredentialCache(ttl time.Duration) *credentialCache {
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	return &credentialCache{
		ttl:     ttl,
		entries: make(map[string]cachedCredentialEntry),
		nowFn:   time.Now,
	}
}

func cacheKey(workspaceID, credentialID string) string {
	return workspaceID + ":" + credentialID
}

func (c *credentialCache) get(workspaceID, credentialID string) (DecryptedCredential, bool) {
	if c == nil || workspaceID == "" || credentialID == "" {
		return DecryptedCredential{}, false
	}
	key := cacheKey(workspaceID, credentialID)

	c.mu.RLock()
	entry, ok := c.entries[key]
	now := c.nowFn()
	c.mu.RUnlock()

	if !ok {
		return DecryptedCredential{}, false
	}
	if !now.Before(entry.expiresAt) {
		c.delete(workspaceID, credentialID)
		return DecryptedCredential{}, false
	}
	return entry.cred, true
}

func (c *credentialCache) set(workspaceID, credentialID string, cred DecryptedCredential) {
	if c == nil || workspaceID == "" || credentialID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[cacheKey(workspaceID, credentialID)] = cachedCredentialEntry{
		cred:      cred,
		expiresAt: c.nowFn().Add(c.ttl),
	}
}

func (c *credentialCache) delete(workspaceID, credentialID string) {
	if c == nil || workspaceID == "" || credentialID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, cacheKey(workspaceID, credentialID))
}

func (c *credentialCache) deleteByApplication(workspaceID, applicationID string) {
	if c == nil || workspaceID == "" || applicationID == "" {
		return
	}
	prefix := workspaceID + ":"
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, entry := range c.entries {
		if strings.HasPrefix(k, prefix) && entry.cred.ApplicationID == applicationID {
			delete(c.entries, k)
		}
	}
}
