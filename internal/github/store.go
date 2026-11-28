package github

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Store handles PostgreSQL persistence for GitHub connections and repository bindings.
type Store struct {
	pool *pgxpool.Pool
}

// NewStore creates a PostgreSQL-backed GitHub Store.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) UpsertGitHubConnection(ctx context.Context, conn GitHubConnection) (GitHubConnection, error) {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO github_connections (
			id, workspace_id, connected_by, github_user_id, github_login, avatar_url, scopes, access_token_encrypted
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (workspace_id) DO UPDATE SET
			connected_by           = EXCLUDED.connected_by,
			github_user_id         = EXCLUDED.github_user_id,
			github_login           = EXCLUDED.github_login,
			avatar_url             = EXCLUDED.avatar_url,
			scopes                 = EXCLUDED.scopes,
			access_token_encrypted = EXCLUDED.access_token_encrypted,
			updated_at             = NOW()
		RETURNING id, workspace_id, connected_by, github_user_id, github_login, avatar_url, scopes, access_token_encrypted, created_at, updated_at
	`, conn.ID, conn.WorkspaceID, conn.ConnectedBy, conn.GitHubUserID, conn.GitHubLogin, conn.AvatarURL, conn.Scopes, conn.AccessTokenEncrypted).Scan(
		&conn.ID,
		&conn.WorkspaceID,
		&conn.ConnectedBy,
		&conn.GitHubUserID,
		&conn.GitHubLogin,
		&conn.AvatarURL,
		&conn.Scopes,
		&conn.AccessTokenEncrypted,
		&conn.CreatedAt,
		&conn.UpdatedAt,
	)
	if err != nil {
		return GitHubConnection{}, fmt.Errorf("upsert github connection: %w", err)
	}
	return conn, nil
}

func (s *Store) GetGitHubConnectionByWorkspace(ctx context.Context, workspaceID string) (GitHubConnection, error) {
	var conn GitHubConnection
	err := s.pool.QueryRow(ctx, `
		SELECT id, workspace_id, connected_by, github_user_id, github_login, avatar_url, scopes, access_token_encrypted, created_at, updated_at
		FROM github_connections
		WHERE workspace_id = $1
	`, workspaceID).Scan(
		&conn.ID,
		&conn.WorkspaceID,
		&conn.ConnectedBy,
		&conn.GitHubUserID,
		&conn.GitHubLogin,
		&conn.AvatarURL,
		&conn.Scopes,
		&conn.AccessTokenEncrypted,
		&conn.CreatedAt,
		&conn.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return GitHubConnection{}, ErrGitHubNotConnected
		}
		return GitHubConnection{}, fmt.Errorf("get github connection: %w", err)
	}
	return conn, nil
}

// AuthorizeAppAccess verifies that developerID belongs to appID within workspaceID
// and optionally requires maintainer/owner privileges.
func (s *Store) AuthorizeAppAccess(ctx context.Context, workspaceID, developerID, appID string, requireWrite bool) error {
	var role string
	err := s.pool.QueryRow(ctx, `
		SELECT am.role
		FROM applications a
		JOIN application_members am ON am.application_id = a.id
		WHERE a.id = $1
		  AND a.workspace_id = $2
		  AND am.developer_id = $3
		  AND a.status <> 'deleted'
	`, appID, workspaceID, developerID).Scan(&role)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("check application access: %w", err)
	}
	if requireWrite && role != "owner" && role != "maintainer" {
		return fmt.Errorf("%w: role %q cannot modify repository settings", ErrForbidden, role)
	}
	return nil
}

func (s *Store) InsertApplicationRepository(ctx context.Context, repo ApplicationRepository) (ApplicationRepository, error) {
	err := s.pool.QueryRow(ctx, `
		INSERT INTO application_repositories (
			id, application_id, workspace_id, github_connection_id,
			repo_id, repo_full_name, default_branch, deploy_branch,
			root_directory, auto_deploy_enabled, webhook_id, webhook_secret_encrypted
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, application_id, workspace_id, github_connection_id,
		          repo_id, repo_full_name, default_branch, deploy_branch,
		          root_directory, auto_deploy_enabled, webhook_id, webhook_secret_encrypted,
		          created_at, updated_at
	`,
		repo.ID, repo.ApplicationID, repo.WorkspaceID, repo.GitHubConnectionID,
		repo.RepoID, repo.RepoFullName, repo.DefaultBranch, repo.DeployBranch,
		repo.RootDirectory, repo.AutoDeployEnabled, repo.WebhookID, repo.WebhookSecretEncrypted,
	).Scan(
		&repo.ID, &repo.ApplicationID, &repo.WorkspaceID, &repo.GitHubConnectionID,
		&repo.RepoID, &repo.RepoFullName, &repo.DefaultBranch, &repo.DeployBranch,
		&repo.RootDirectory, &repo.AutoDeployEnabled, &repo.WebhookID, &repo.WebhookSecretEncrypted,
		&repo.CreatedAt, &repo.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ApplicationRepository{}, ErrRepositoryAlreadyLinked
		}
		return ApplicationRepository{}, fmt.Errorf("insert application repository: %w", err)
	}
	return repo, nil
}

func (s *Store) GetApplicationRepository(ctx context.Context, workspaceID, appID string) (ApplicationRepository, error) {
	var repo ApplicationRepository
	err := s.pool.QueryRow(ctx, `
		SELECT id, application_id, workspace_id, github_connection_id,
		       repo_id, repo_full_name, default_branch, deploy_branch,
		       root_directory, auto_deploy_enabled, webhook_id, webhook_secret_encrypted,
		       created_at, updated_at
		FROM application_repositories
		WHERE application_id = $1 AND workspace_id = $2
	`, appID, workspaceID).Scan(
		&repo.ID, &repo.ApplicationID, &repo.WorkspaceID, &repo.GitHubConnectionID,
		&repo.RepoID, &repo.RepoFullName, &repo.DefaultBranch, &repo.DeployBranch,
		&repo.RootDirectory, &repo.AutoDeployEnabled, &repo.WebhookID, &repo.WebhookSecretEncrypted,
		&repo.CreatedAt, &repo.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ApplicationRepository{}, ErrNotFound
		}
		return ApplicationRepository{}, fmt.Errorf("get application repository: %w", err)
	}
	return repo, nil
}

func (s *Store) UpdateApplicationRepository(ctx context.Context, workspaceID, appID string, in UpdateRepositoryInput) (ApplicationRepository, error) {
	current, err := s.GetApplicationRepository(ctx, workspaceID, appID)
	if err != nil {
		return ApplicationRepository{}, err
	}

	if in.DeployBranch != nil {
		b := strings.TrimSpace(*in.DeployBranch)
		if b == "" {
			return ApplicationRepository{}, fmt.Errorf("%w: deploy_branch cannot be empty", ErrInvalidInput)
		}
		current.DeployBranch = b
	}
	if in.RootDirectory != nil {
		current.RootDirectory = normalizeRootDirectory(*in.RootDirectory)
	}
	if in.AutoDeployEnabled != nil {
		current.AutoDeployEnabled = *in.AutoDeployEnabled
	}

	err = s.pool.QueryRow(ctx, `
		UPDATE application_repositories
		SET deploy_branch = $3,
		    root_directory = $4,
		    auto_deploy_enabled = $5,
		    updated_at = NOW()
		WHERE application_id = $1 AND workspace_id = $2
		RETURNING updated_at
	`, appID, workspaceID, current.DeployBranch, current.RootDirectory, current.AutoDeployEnabled).Scan(&current.UpdatedAt)
	if err != nil {
		return ApplicationRepository{}, fmt.Errorf("update application repository: %w", err)
	}
	return current, nil
}

func (s *Store) DeleteApplicationRepository(ctx context.Context, workspaceID, appID string) error {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM application_repositories
		WHERE application_id = $1 AND workspace_id = $2
	`, appID, workspaceID)
	if err != nil {
		return fmt.Errorf("delete application repository: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListRepositoriesByFullName(ctx context.Context, repoFullName string) ([]ApplicationRepository, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ar.id, ar.application_id, ar.workspace_id, ar.github_connection_id,
		       ar.repo_id, ar.repo_full_name, ar.default_branch, ar.deploy_branch,
		       ar.root_directory, ar.auto_deploy_enabled, ar.webhook_id, ar.webhook_secret_encrypted,
		       ar.created_at, ar.updated_at
		FROM application_repositories ar
		JOIN applications a ON a.id = ar.application_id
		WHERE LOWER(ar.repo_full_name) = LOWER($1)
		  AND a.status <> 'deleted'
		ORDER BY ar.created_at ASC
	`, strings.TrimSpace(repoFullName))
	if err != nil {
		return nil, fmt.Errorf("list repositories by full name: %w", err)
	}
	defer rows.Close()

	var list []ApplicationRepository
	for rows.Next() {
		var r ApplicationRepository
		if err := rows.Scan(
			&r.ID, &r.ApplicationID, &r.WorkspaceID, &r.GitHubConnectionID,
			&r.RepoID, &r.RepoFullName, &r.DefaultBranch, &r.DeployBranch,
			&r.RootDirectory, &r.AutoDeployEnabled, &r.WebhookID, &r.WebhookSecretEncrypted,
			&r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}
