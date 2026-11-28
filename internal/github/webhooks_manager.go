package github

import (
	"context"
	"fmt"
	"strings"
)

// ConnectRepository binds a GitHub repository and branch to an application, generates a per-app
// signing secret, registers the push webhook on GitHub, and persists the configuration.
func (s *Service) ConnectRepository(
	ctx context.Context,
	workspaceID, developerID, appID string,
	in ConnectRepositoryInput,
) (ApplicationRepository, error) {
	if err := s.store.AuthorizeAppAccess(ctx, workspaceID, developerID, appID, true); err != nil {
		return ApplicationRepository{}, err
	}

	owner, repoName, err := splitRepoFullName(in.RepoFullName)
	if err != nil {
		return ApplicationRepository{}, err
	}

	conn, accessToken, err := s.decryptedWorkspaceToken(ctx, workspaceID)
	if err != nil {
		return ApplicationRepository{}, err
	}

	repoInfo, err := s.client.GetRepository(ctx, accessToken, owner, repoName)
	if err != nil {
		return ApplicationRepository{}, fmt.Errorf("verify repository %s/%s: %w", owner, repoName, err)
	}

	deployBranch := strings.TrimSpace(in.DeployBranch)
	if deployBranch == "" {
		deployBranch = repoInfo.DefaultBranch
		if deployBranch == "" {
			deployBranch = "main"
		}
	}

	autoDeploy := true
	if in.AutoDeployEnabled != nil {
		autoDeploy = *in.AutoDeployEnabled
	}

	rawWebhookSecret, err := generateWebhookSecret()
	if err != nil {
		return ApplicationRepository{}, err
	}
	encryptedSecret, err := s.cipher.EncryptString(rawWebhookSecret)
	if err != nil {
		return ApplicationRepository{}, fmt.Errorf("encrypt webhook secret: %w", err)
	}

	webhookCallbackURL := s.cfg.PublicBaseURL + "/v1/webhooks/github"
	webhookID, err := s.client.CreateWebhook(ctx, accessToken, owner, repoName, webhookCallbackURL, rawWebhookSecret)
	if err != nil {
		return ApplicationRepository{}, fmt.Errorf("register github webhook: %w", err)
	}

	bindingID, err := newPrefixedID("repo")
	if err != nil {
		_ = s.client.DeleteWebhook(ctx, accessToken, owner, repoName, webhookID)
		return ApplicationRepository{}, err
	}

	saved, err := s.store.InsertApplicationRepository(ctx, ApplicationRepository{
		ID:                     bindingID,
		ApplicationID:          appID,
		WorkspaceID:            workspaceID,
		GitHubConnectionID:     conn.ID,
		RepoID:                 repoInfo.ID,
		RepoFullName:           repoInfo.FullName,
		DefaultBranch:          repoInfo.DefaultBranch,
		DeployBranch:           deployBranch,
		RootDirectory:          normalizeRootDirectory(in.RootDirectory),
		AutoDeployEnabled:      autoDeploy,
		WebhookID:              webhookID,
		WebhookSecretEncrypted: encryptedSecret,
	})
	if err != nil {
		// Roll back remote webhook so orphaned hooks do not linger on GitHub.
		_ = s.client.DeleteWebhook(ctx, accessToken, owner, repoName, webhookID)
		return ApplicationRepository{}, err
	}

	return saved, nil
}

// GetApplicationRepository returns the repository binding for an application (Viewer+ RBAC).
func (s *Service) GetApplicationRepository(ctx context.Context, workspaceID, developerID, appID string) (ApplicationRepository, error) {
	if err := s.store.AuthorizeAppAccess(ctx, workspaceID, developerID, appID, false); err != nil {
		return ApplicationRepository{}, err
	}
	return s.store.GetApplicationRepository(ctx, workspaceID, appID)
}

// UpdateApplicationRepository modifies deploy_branch, root_directory, or auto_deploy_enabled (Maintainer+ RBAC).
func (s *Service) UpdateApplicationRepository(
	ctx context.Context,
	workspaceID, developerID, appID string,
	in UpdateRepositoryInput,
) (ApplicationRepository, error) {
	if err := s.store.AuthorizeAppAccess(ctx, workspaceID, developerID, appID, true); err != nil {
		return ApplicationRepository{}, err
	}
	return s.store.UpdateApplicationRepository(ctx, workspaceID, appID, in)
}

// DisconnectRepository deletes the remote GitHub webhook and removes the local repository binding.
func (s *Service) DisconnectRepository(ctx context.Context, workspaceID, developerID, appID string) error {
	if err := s.store.AuthorizeAppAccess(ctx, workspaceID, developerID, appID, true); err != nil {
		return err
	}

	binding, err := s.store.GetApplicationRepository(ctx, workspaceID, appID)
	if err != nil {
		return err
	}

	if binding.WebhookID > 0 {
		if _, accessToken, tokErr := s.decryptedWorkspaceToken(ctx, workspaceID); tokErr == nil {
			if owner, repoName, splitErr := splitRepoFullName(binding.RepoFullName); splitErr == nil {
				_ = s.client.DeleteWebhook(ctx, accessToken, owner, repoName, binding.WebhookID)
			}
		}
	}

	return s.store.DeleteApplicationRepository(ctx, workspaceID, appID)
}
