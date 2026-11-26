package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements Repository using PostgreSQL and pgxpool.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore constructs a PostgreSQL-backed control plane repository.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

// mapDBError translates PostgreSQL driver and constraint errors into domain sentinel errors.
func mapDBError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "23503": // foreign_key_violation
			return ErrNotFound
		case "23514": // check_violation
			return ErrInvalidInput
		}
	}
	return err
}

// OnboardDeveloper atomically creates a developer, personal workspace, owner membership, and API key.
func (s *PostgresStore) OnboardDeveloper(ctx context.Context, dev Developer, ws Workspace, member WorkspaceMember, key APIKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin onboard tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	normEmail := strings.ToLower(strings.TrimSpace(dev.Email))
	normSlug := strings.ToLower(strings.TrimSpace(ws.Slug))

	_, err = tx.Exec(ctx, `
		INSERT INTO developers (id, email, name, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5)
	`, dev.ID, normEmail, dev.Name, dev.CreatedAt, dev.UpdatedAt)
	if err != nil {
		return mapDBError(err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO workspaces (id, name, slug, owner_id, max_applications, requests_per_sec, burst_size, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, ws.ID, ws.Name, normSlug, ws.OwnerID, ws.Quotas.MaxApplications, ws.Quotas.RequestsPerSec, ws.Quotas.BurstSize, ws.CreatedAt, ws.UpdatedAt)
	if err != nil {
		return mapDBError(err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO workspace_members (workspace_id, developer_id, role, joined_at)
		VALUES ($1, $2, $3, $4)
	`, member.WorkspaceID, member.DeveloperID, member.Role, member.JoinedAt)
	if err != nil {
		return mapDBError(err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO api_keys (id, workspace_id, developer_id, key_hash, prefix, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, key.ID, key.WorkspaceID, key.DeveloperID, key.KeyHash, key.Prefix, key.CreatedAt)
	if err != nil {
		return mapDBError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit onboard tx: %w", err)
	}
	return nil
}

// DeleteWorkspaceCascade deletes a workspace; PostgreSQL ON DELETE CASCADE removes all child records.
func (s *PostgresStore) DeleteWorkspaceCascade(ctx context.Context, workspaceID string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM workspaces WHERE id = $1`, workspaceID)
	if err != nil {
		return mapDBError(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) GetDeveloperByID(ctx context.Context, devID string) (Developer, error) {
	var dev Developer
	err := s.pool.QueryRow(ctx, `
		SELECT id, email, name, created_at, updated_at
		FROM developers
		WHERE id = $1
	`, devID).Scan(&dev.ID, &dev.Email, &dev.Name, &dev.CreatedAt, &dev.UpdatedAt)
	if err != nil {
		return Developer{}, mapDBError(err)
	}
	return dev, nil
}

func (s *PostgresStore) GetWorkspaceByID(ctx context.Context, workspaceID string) (Workspace, error) {
	var ws Workspace
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, slug, owner_id, max_applications, requests_per_sec, burst_size, created_at, updated_at
		FROM workspaces
		WHERE id = $1
	`, workspaceID).Scan(
		&ws.ID, &ws.Name, &ws.Slug, &ws.OwnerID,
		&ws.Quotas.MaxApplications, &ws.Quotas.RequestsPerSec, &ws.Quotas.BurstSize,
		&ws.CreatedAt, &ws.UpdatedAt,
	)
	if err != nil {
		return Workspace{}, mapDBError(err)
	}
	return ws, nil
}

func (s *PostgresStore) GetWorkspaceBySlug(ctx context.Context, slug string) (Workspace, error) {
	var ws Workspace
	normSlug := strings.ToLower(strings.TrimSpace(slug))
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, slug, owner_id, max_applications, requests_per_sec, burst_size, created_at, updated_at
		FROM workspaces
		WHERE slug = $1
	`, normSlug).Scan(
		&ws.ID, &ws.Name, &ws.Slug, &ws.OwnerID,
		&ws.Quotas.MaxApplications, &ws.Quotas.RequestsPerSec, &ws.Quotas.BurstSize,
		&ws.CreatedAt, &ws.UpdatedAt,
	)
	if err != nil {
		return Workspace{}, mapDBError(err)
	}
	return ws, nil
}

func (s *PostgresStore) GetAPIKeyByHash(ctx context.Context, keyHash string) (APIKey, error) {
	var key APIKey
	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, developer_id, key_hash, prefix, created_at
		FROM api_keys
		WHERE key_hash = $1
	`, keyHash).Scan(&key.ID, &key.WorkspaceID, &key.DeveloperID, &key.KeyHash, &key.Prefix, &key.CreatedAt)
	if err != nil {
		return APIKey{}, mapDBError(err)
	}
	return key, nil
}

func (s *PostgresStore) GetWorkspaceMembership(ctx context.Context, workspaceID, developerID string) (WorkspaceMember, error) {
	var m WorkspaceMember
	err := s.pool.QueryRow(ctx, `
		SELECT workspace_id, developer_id, role, joined_at
		FROM workspace_members
		WHERE workspace_id = $1 AND developer_id = $2
	`, workspaceID, developerID).Scan(&m.WorkspaceID, &m.DeveloperID, &m.Role, &m.JoinedAt)
	if err != nil {
		return WorkspaceMember{}, mapDBError(err)
	}
	return m, nil
}

// CreateApplicationWithOwner atomically inserts an application and its initial owner membership.
func (s *PostgresStore) CreateApplicationWithOwner(ctx context.Context, app Application, owner ApplicationMember) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin create app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		INSERT INTO applications (id, workspace_id, created_by, name, description, environment, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, app.ID, app.WorkspaceID, app.CreatedBy, app.Name, app.Description, app.Environment, app.Status, app.CreatedAt, app.UpdatedAt)
	if err != nil {
		return mapDBError(err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO application_members (application_id, developer_id, role, added_at)
		VALUES ($1, $2, $3, $4)
	`, owner.ApplicationID, owner.DeveloperID, owner.Role, owner.AddedAt)
	if err != nil {
		return mapDBError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit create app tx: %w", err)
	}
	return nil
}

// GetApplication fetches an application only if it belongs to workspaceID AND developerID is a member.
func (s *PostgresStore) GetApplication(ctx context.Context, workspaceID, developerID, appID string) (Application, error) {
	var app Application
	err := s.pool.QueryRow(ctx, `
		SELECT a.id, a.workspace_id, a.created_by, a.name, a.description, a.environment, a.status, a.created_at, a.updated_at
		FROM applications a
		JOIN application_members am ON am.application_id = a.id
		WHERE a.workspace_id = $1 AND am.developer_id = $2 AND a.id = $3
	`, workspaceID, developerID, appID).Scan(
		&app.ID, &app.WorkspaceID, &app.CreatedBy, &app.Name,
		&app.Description, &app.Environment, &app.Status, &app.CreatedAt, &app.UpdatedAt,
	)
	if err != nil {
		return Application{}, mapDBError(err)
	}
	return app, nil
}

// ListApplications returns tenant applications where developerID is a member, supporting optional filters.
func (s *PostgresStore) ListApplications(ctx context.Context, workspaceID, developerID string, filter ApplicationFilter) ([]Application, error) {
	query := `
		SELECT a.id, a.workspace_id, a.created_by, a.name, a.description, a.environment, a.status, a.created_at, a.updated_at
		FROM applications a
		JOIN application_members am ON am.application_id = a.id
		WHERE a.workspace_id = $1 AND am.developer_id = $2
	`
	args := []any{workspaceID, developerID}
	argIdx := 3

	if filter.OwnerID != "" {
		query += fmt.Sprintf(`
			AND EXISTS (
				SELECT 1 FROM application_members owner_am
				WHERE owner_am.application_id = a.id
				  AND owner_am.developer_id = $%d
				  AND owner_am.role = 'owner'
			)
		`, argIdx)
		args = append(args, filter.OwnerID)
		argIdx++
	}

	if filter.Environment != "" {
		query += fmt.Sprintf(` AND a.environment = $%d`, argIdx)
		args = append(args, filter.Environment)
		argIdx++
	}

	if filter.Status != "" {
		query += fmt.Sprintf(` AND a.status = $%d`, argIdx)
		args = append(args, filter.Status)
		argIdx++
	}

	query += ` ORDER BY a.created_at ASC`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	apps := make([]Application, 0)
	for rows.Next() {
		var app Application
		if err := rows.Scan(
			&app.ID, &app.WorkspaceID, &app.CreatedBy, &app.Name,
			&app.Description, &app.Environment, &app.Status, &app.CreatedAt, &app.UpdatedAt,
		); err != nil {
			return nil, mapDBError(err)
		}
		apps = append(apps, app)
	}
	if err := rows.Err(); err != nil {
		return nil, mapDBError(err)
	}
	return apps, nil
}

func (s *PostgresStore) CountApplications(ctx context.Context, workspaceID string) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM applications WHERE workspace_id = $1`, workspaceID).Scan(&count)
	if err != nil {
		return 0, mapDBError(err)
	}
	return count, nil
}

// verifyAppAccess confirms the application exists in workspaceID and developerID holds an allowed role.
// Returns ErrNotFound if the app does not exist, belongs to another workspace, or caller is not a member.
// Returns ErrForbidden if caller is a member but lacks one of the required roles.
func verifyAppAccess(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, workspaceID, developerID, appID string, allowedRoles ...AppMemberRole) error {
	var role AppMemberRole
	err := q.QueryRow(ctx, `
		SELECT am.role
		FROM application_members am
		JOIN applications a ON a.id = am.application_id
		WHERE a.workspace_id = $1 AND am.developer_id = $2 AND a.id = $3
	`, workspaceID, developerID, appID).Scan(&role)
	if err != nil {
		return mapDBError(err)
	}

	if len(allowedRoles) == 0 {
		return nil
	}
	for _, allowed := range allowedRoles {
		if role == allowed {
			return nil
		}
	}
	return ErrForbidden
}

func (s *PostgresStore) UpdateApplication(ctx context.Context, workspaceID, developerID string, app Application) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin update app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, developerID, app.ID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `
		UPDATE applications
		SET name = $1, description = $2, environment = $3, status = $4, updated_at = $5
		WHERE id = $6 AND workspace_id = $7
	`, app.Name, app.Description, app.Environment, app.Status, app.UpdatedAt, app.ID, workspaceID)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) DeleteApplication(ctx context.Context, workspaceID, developerID, appID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete app tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, developerID, appID, AppRoleOwner); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `DELETE FROM applications WHERE id = $1 AND workspace_id = $2`, appID, workspaceID)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

// AddApplicationMember grants another workspace member access to a specific application.
func (s *PostgresStore) AddApplicationMember(ctx context.Context, workspaceID, actorDeveloperID string, member ApplicationMember) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin add app member tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, actorDeveloperID, member.ApplicationID, AppRoleOwner); err != nil {
		return err
	}

	// Enforce tenant isolation: target developer must belong to the same workspace.
	var inWorkspace bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM workspace_members
			WHERE workspace_id = $1 AND developer_id = $2
		)
	`, workspaceID, member.DeveloperID).Scan(&inWorkspace)
	if err != nil {
		return mapDBError(err)
	}
	if !inWorkspace {
		return fmt.Errorf("%w: target developer is not a member of this workspace", ErrInvalidInput)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO application_members (application_id, developer_id, role, added_at)
		VALUES ($1, $2, $3, $4)
	`, member.ApplicationID, member.DeveloperID, member.Role, member.AddedAt)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) GetApplicationMembership(ctx context.Context, workspaceID, developerID, appID string) (ApplicationMember, error) {
	var m ApplicationMember
	err := s.pool.QueryRow(ctx, `
		SELECT am.application_id, am.developer_id, am.role, am.added_at
		FROM application_members am
		JOIN applications a ON a.id = am.application_id
		WHERE a.workspace_id = $1 AND am.developer_id = $2 AND am.application_id = $3
	`, workspaceID, developerID, appID).Scan(&m.ApplicationID, &m.DeveloperID, &m.Role, &m.AddedAt)
	if err != nil {
		return ApplicationMember{}, mapDBError(err)
	}
	return m, nil
}

func (s *PostgresStore) ListApplicationMembers(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationMember, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT application_id, developer_id, role, added_at
		FROM application_members
		WHERE application_id = $1
		ORDER BY added_at ASC
	`, appID)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	members := make([]ApplicationMember, 0)
	for rows.Next() {
		var m ApplicationMember
		if err := rows.Scan(&m.ApplicationID, &m.DeveloperID, &m.Role, &m.AddedAt); err != nil {
			return nil, mapDBError(err)
		}
		members = append(members, m)
	}
	return members, mapDBError(rows.Err())
}

func (s *PostgresStore) RemoveApplicationMember(ctx context.Context, workspaceID, actorDeveloperID, appID, targetDeveloperID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin remove app member tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, actorDeveloperID, appID, AppRoleOwner); err != nil {
		return err
	}

	// Prevent removing the last owner so an application never becomes orphaned.
	var targetRole AppMemberRole
	err = tx.QueryRow(ctx, `
		SELECT role FROM application_members
		WHERE application_id = $1 AND developer_id = $2
	`, appID, targetDeveloperID).Scan(&targetRole)
	if err != nil {
		return mapDBError(err)
	}

	if targetRole == AppRoleOwner {
		var ownerCount int
		err = tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM application_members
			WHERE application_id = $1 AND role = 'owner'
		`, appID).Scan(&ownerCount)
		if err != nil {
			return mapDBError(err)
		}
		if ownerCount <= 1 {
			return fmt.Errorf("%w: cannot remove the sole owner of an application", ErrInvalidInput)
		}
	}

	_, err = tx.Exec(ctx, `
		DELETE FROM application_members
		WHERE application_id = $1 AND developer_id = $2
	`, appID, targetDeveloperID)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

// CreateApplicationVersion atomically assigns the next sequential version_number
// using row-level locking on the parent application to prevent concurrent race conditions.
func (s *PostgresStore) CreateApplicationVersion(ctx context.Context, workspaceID, developerID string, version ApplicationVersion) (ApplicationVersion, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ApplicationVersion{}, fmt.Errorf("begin create version tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock parent application row to serialize concurrent version increments safely.
	var lockedID string
	err = tx.QueryRow(ctx, `
		SELECT a.id
		FROM applications a
		JOIN application_members am ON am.application_id = a.id
		WHERE a.id = $1 AND a.workspace_id = $2 AND am.developer_id = $3
		  AND am.role IN ('owner', 'maintainer')
		FOR UPDATE OF a
	`, version.ApplicationID, workspaceID, developerID).Scan(&lockedID)
	if err != nil {
		return ApplicationVersion{}, mapDBError(err)
	}

	var nextVersion int
	err = tx.QueryRow(ctx, `
		SELECT COALESCE(MAX(version_number), 0) + 1
		FROM application_versions
		WHERE application_id = $1
	`, version.ApplicationID).Scan(&nextVersion)
	if err != nil {
		return ApplicationVersion{}, mapDBError(err)
	}

	version.VersionNumber = nextVersion

	_, err = tx.Exec(ctx, `
		INSERT INTO application_versions (id, application_id, version_number, semantic_version, schema_version, manifest_yaml, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, version.ID, version.ApplicationID, version.VersionNumber, version.SemanticVersion, version.SchemaVersion, version.ManifestYAML, version.CreatedBy, version.CreatedAt)
	if err != nil {
		return ApplicationVersion{}, mapDBError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return ApplicationVersion{}, fmt.Errorf("commit create version tx: %w", err)
	}
	return version, nil
}

func (s *PostgresStore) GetApplicationVersion(ctx context.Context, workspaceID, developerID, appID, versionID string) (ApplicationVersion, error) {
	var v ApplicationVersion
	err := s.pool.QueryRow(ctx, `
		SELECT v.id, v.application_id, v.version_number, v.semantic_version, v.schema_version, v.manifest_yaml, v.created_by, v.created_at
		FROM application_versions v
		JOIN applications a ON a.id = v.application_id
		JOIN application_members am ON am.application_id = a.id
		WHERE a.workspace_id = $1 AND am.developer_id = $2 AND v.application_id = $3 AND v.id = $4
	`, workspaceID, developerID, appID, versionID).Scan(
		&v.ID, &v.ApplicationID, &v.VersionNumber, &v.SemanticVersion,
		&v.SchemaVersion, &v.ManifestYAML, &v.CreatedBy, &v.CreatedAt,
	)
	if err != nil {
		return ApplicationVersion{}, mapDBError(err)
	}
	return v, nil
}

func (s *PostgresStore) ListApplicationVersions(ctx context.Context, workspaceID, developerID, appID string) ([]ApplicationVersion, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, application_id, version_number, semantic_version, schema_version, manifest_yaml, created_by, created_at
		FROM application_versions
		WHERE application_id = $1
		ORDER BY version_number DESC
	`, appID)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	versions := make([]ApplicationVersion, 0)
	for rows.Next() {
		var v ApplicationVersion
		if err := rows.Scan(
			&v.ID, &v.ApplicationID, &v.VersionNumber, &v.SemanticVersion,
			&v.SchemaVersion, &v.ManifestYAML, &v.CreatedBy, &v.CreatedAt,
		); err != nil {
			return nil, mapDBError(err)
		}
		versions = append(versions, v)
	}
	return versions, mapDBError(rows.Err())
}

func marshalJSONB(m map[string]any) ([]byte, error) {
	if m == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}

func unmarshalJSONB(raw []byte) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// RegisterComponent attaches an independently managed component (backend, database, storage, worker)
// to a specific immutable application version.
func (s *PostgresStore) RegisterComponent(ctx context.Context, workspaceID, developerID string, comp ApplicationComponent) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin register component tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, developerID, comp.ApplicationID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return err
	}

	// Ensure versionID actually belongs to comp.ApplicationID.
	var versionMatches bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM application_versions
			WHERE id = $1 AND application_id = $2
		)
	`, comp.VersionID, comp.ApplicationID).Scan(&versionMatches)
	if err != nil {
		return mapDBError(err)
	}
	if !versionMatches {
		return ErrNotFound
	}

	cfgBytes, err := marshalJSONB(comp.Config)
	if err != nil {
		return fmt.Errorf("%w: invalid component config json", ErrInvalidInput)
	}
	bindingBytes, err := marshalJSONB(comp.ProviderBinding)
	if err != nil {
		return fmt.Errorf("%w: invalid provider binding json", ErrInvalidInput)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO application_components (id, application_id, version_id, name, component_type, runtime, framework, config, provider_binding, status, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, comp.ID, comp.ApplicationID, comp.VersionID, comp.Name, comp.ComponentType, comp.Runtime, comp.Framework, cfgBytes, bindingBytes, comp.Status, comp.CreatedAt)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) ListComponents(ctx context.Context, workspaceID, developerID, appID, versionID string) ([]ApplicationComponent, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, application_id, version_id, name, component_type, runtime, framework, config, provider_binding, status, created_at
		FROM application_components
		WHERE application_id = $1 AND version_id = $2
		ORDER BY created_at ASC
	`, appID, versionID)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	components := make([]ApplicationComponent, 0)
	for rows.Next() {
		var c ApplicationComponent
		var cfgRaw, bindingRaw []byte
		if err := rows.Scan(
			&c.ID, &c.ApplicationID, &c.VersionID, &c.Name, &c.ComponentType,
			&c.Runtime, &c.Framework, &cfgRaw, &bindingRaw, &c.Status, &c.CreatedAt,
		); err != nil {
			return nil, mapDBError(err)
		}
		if c.Config, err = unmarshalJSONB(cfgRaw); err != nil {
			return nil, err
		}
		if c.ProviderBinding, err = unmarshalJSONB(bindingRaw); err != nil {
			return nil, err
		}
		components = append(components, c)
	}
	return components, mapDBError(rows.Err())
}

// CreateDeployment records a deployment attempt linked to an immutable application version.
func (s *PostgresStore) CreateDeployment(ctx context.Context, workspaceID, developerID string, dep Deployment) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin create deployment tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := verifyAppAccess(ctx, tx, workspaceID, developerID, dep.ApplicationID, AppRoleOwner, AppRoleMaintainer); err != nil {
		return err
	}

	var versionMatches bool
	err = tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM application_versions
			WHERE id = $1 AND application_id = $2
		)
	`, dep.VersionID, dep.ApplicationID).Scan(&versionMatches)
	if err != nil {
		return mapDBError(err)
	}
	if !versionMatches {
		return ErrNotFound
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO deployments (id, application_id, version_id, environment, status, error_message, triggered_by, started_at, finished_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, dep.ID, dep.ApplicationID, dep.VersionID, dep.Environment, dep.Status, dep.ErrorMessage, dep.TriggeredBy, dep.StartedAt, dep.FinishedAt)
	if err != nil {
		return mapDBError(err)
	}

	return tx.Commit(ctx)
}

func (s *PostgresStore) GetDeployment(ctx context.Context, workspaceID, developerID, deploymentID string) (Deployment, error) {
	var d Deployment
	err := s.pool.QueryRow(ctx, `
		SELECT d.id, d.application_id, d.version_id, d.environment, d.status, d.error_message, d.triggered_by, d.started_at, d.finished_at
		FROM deployments d
		JOIN applications a ON a.id = d.application_id
		JOIN application_members am ON am.application_id = a.id
		WHERE a.workspace_id = $1 AND am.developer_id = $2 AND d.id = $3
	`, workspaceID, developerID, deploymentID).Scan(
		&d.ID, &d.ApplicationID, &d.VersionID, &d.Environment, &d.Status,
		&d.ErrorMessage, &d.TriggeredBy, &d.StartedAt, &d.FinishedAt,
	)
	if err != nil {
		return Deployment{}, mapDBError(err)
	}
	return d, nil
}

func (s *PostgresStore) ListDeployments(ctx context.Context, workspaceID, developerID, appID string) ([]Deployment, error) {
	if err := verifyAppAccess(ctx, s.pool, workspaceID, developerID, appID); err != nil {
		return nil, err
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, application_id, version_id, environment, status, error_message, triggered_by, started_at, finished_at
		FROM deployments
		WHERE application_id = $1
		ORDER BY started_at DESC
	`, appID)
	if err != nil {
		return nil, mapDBError(err)
	}
	defer rows.Close()

	deployments := make([]Deployment, 0)
	for rows.Next() {
		var d Deployment
		if err := rows.Scan(
			&d.ID, &d.ApplicationID, &d.VersionID, &d.Environment, &d.Status,
			&d.ErrorMessage, &d.TriggeredBy, &d.StartedAt, &d.FinishedAt,
		); err != nil {
			return nil, mapDBError(err)
		}
		deployments = append(deployments, d)
	}
	return deployments, mapDBError(rows.Err())
}
