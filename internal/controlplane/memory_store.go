package controlplane

import (
	"context"
	"sort"
	"strings"
	"sync"
)

// MemoryStore is a concurrency-safe, in-memory implementation of Repository.
type MemoryStore struct {
	mu           sync.RWMutex
	developers   map[string]Developer
	emails       map[string]string
	workspaces   map[string]Workspace
	slugs        map[string]string
	members      map[string]WorkspaceMember
	keyHashes    map[string]APIKey
	applications map[string]Application
}

// NewMemoryStore initializes an empty thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		developers:   make(map[string]Developer),
		emails:       make(map[string]string),
		workspaces:   make(map[string]Workspace),
		slugs:        make(map[string]string),
		members:      make(map[string]WorkspaceMember),
		keyHashes:    make(map[string]APIKey),
		applications: make(map[string]Application),
	}
}

func memberCompositeKey(workspaceID, developerID string) string {
	return workspaceID + ":" + developerID
}

// OnboardDeveloper atomically provisions a developer, personal workspace, owner membership, and API key.

func (s *MemoryStore) OnboardDeveloper(_ context.Context, dev Developer, ws Workspace, member WorkspaceMember, key APIKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	normEmail := strings.ToLower(strings.TrimSpace(dev.Email))
	normSlug := strings.ToLower(strings.TrimSpace(ws.Slug))

	if _, exists := s.emails[normEmail]; exists {
		return ErrConflict
	}
	if _, exists := s.slugs[normSlug]; exists {
		return ErrConflict
	}

	if _, exists := s.developers[dev.ID]; exists {
		return ErrConflict
	}

	if _, exists := s.workspaces[ws.ID]; exists {
		return ErrConflict
	}

	dev.Email = normEmail
	ws.Slug = normSlug

	s.developers[dev.ID] = dev
	s.emails[normEmail] = dev.ID
	s.workspaces[ws.ID] = ws
	s.slugs[normSlug] = ws.ID
	s.members[memberCompositeKey(member.WorkspaceID, member.DeveloperID)] = member
	s.keyHashes[key.KeyHash] = key

	return nil
}

// DeleteWorkspaceCascade removes a workspace and all associated memberships, API keys, and applications.
func (s *MemoryStore) DeleteWorkspaceCascade(_ context.Context, workspaceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ws, exists := s.workspaces[workspaceID]
	if !exists {
		return ErrNotFound
	}

	delete(s.slugs, ws.Slug)
	delete(s.workspaces, workspaceID)

	for k, m := range s.members {
		if m.WorkspaceID == workspaceID {
			delete(s.members, k)
		}
	}

	for hash, key := range s.keyHashes {
		if key.WorkspaceID == workspaceID {
			delete(s.keyHashes, hash)
		}
	}

	for id, app := range s.applications {
		if app.WorkspaceID == workspaceID {
			delete(s.applications, id)
		}
	}
	return nil
}

func (s *MemoryStore) GetDeveloperByID(_ context.Context, devID string) (Developer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	dev, exists := s.developers[devID]
	if !exists {
		return Developer{}, ErrNotFound
	}

	return dev, nil
}

func (s *MemoryStore) GetWorkspaceByID(_ context.Context, workspaceID string) (Workspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	ws, exists := s.workspaces[workspaceID]
	if !exists {
		return Workspace{}, ErrNotFound
	}

	return ws, nil
}

func (s *MemoryStore) GetWorkspaceBySlug(_ context.Context, slug string) (Workspace, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	normSlug := strings.ToLower(strings.TrimSpace(slug))
	wsID, exists := s.slugs[normSlug]
	if !exists {
		return Workspace{}, ErrNotFound
	}

	ws, exists := s.workspaces[wsID]
	if !exists {
		return Workspace{}, ErrNotFound
	}

	return ws, nil
}

func (s *MemoryStore) GetAPIKeyByHash(_ context.Context, keyHash string) (APIKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	key, exists := s.keyHashes[keyHash]
	if !exists {
		return APIKey{}, ErrNotFound
	}

	return key, nil
}

func (s *MemoryStore) GetMembership(_ context.Context, workspaceID, developerID string) (WorkspaceMember, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	m, exists := s.members[memberCompositeKey(workspaceID, developerID)]
	if !exists {
		return WorkspaceMember{}, ErrNotFound
	}

	return m, nil
}

func (s *MemoryStore) CreateApplication(_ context.Context, app Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.workspaces[app.WorkspaceID]; !exists {
		return ErrNotFound
	}
	if _, exists := s.applications[app.ID]; exists {
		return ErrConflict
	}

	for _, existing := range s.applications {
		if existing.WorkspaceID == app.WorkspaceID && strings.EqualFold(existing.Name, app.Name) {
			return ErrConflict
		}
	}
	s.applications[app.ID] = app
	return nil
}

func (s *MemoryStore) GetApplication(_ context.Context, workspaceID, appID string) (Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	app, exists := s.applications[appID]
	// Return ErrNotFound both when missing AND when owned by another tenant to prevent ID enumeration.
	if !exists || app.WorkspaceID != workspaceID {
		return Application{}, ErrNotFound
	}
	return app, nil
}

func (s *MemoryStore) ListApplication(_ context.Context, workspaceID string) ([]Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]Application, 0)
	for _, app := range s.applications {
		if app.WorkspaceID == workspaceID {
			result = append(result, app)
		}
	}

	// Sort deterministically by creation timestamp so API responses and tests are predictable.
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.Before(result[j].CreatedAt)
	})

	return result, nil
}

func (s *MemoryStore) CountApplication(_ context.Context, workspaceID string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	count := 0
	for _, app := range s.applications {
		if app.WorkspaceID == workspaceID {
			count++
		}
	}
	return count, nil
}

func (s *MemoryStore) UpdateApplication(_ context.Context, app Application) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, exists := s.applications[app.ID]
	if !exists || existing.WorkspaceID != app.WorkspaceID {
		return ErrNotFound
	}

	// Prevent renaming an app to collide with another app in the same workspace.
	for _, other := range s.applications {
		if other.WorkspaceID == app.WorkspaceID && other.ID != app.ID && strings.EqualFold(other.Name, app.Name) {
			return ErrConflict
		}
	}

	s.applications[app.ID] = app
	return nil
}

func (s *MemoryStore) DeleteApplication(_ context.Context, workspaceID, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing, exists := s.applications[appID]
	if !exists || existing.WorkspaceID != workspaceID {
		return ErrNotFound
	}

	delete(s.applications, appID)
	return nil
}
