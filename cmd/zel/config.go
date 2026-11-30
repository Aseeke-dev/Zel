package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultControlPlaneURL = "http://localhost:8080"

// CLIConfig persists the active developer profile and API credentials in ~/.zel/config.json.
type CLIConfig struct {
	APIURL         string `json:"api_url"`
	APIKey         string `json:"api_key"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	WorkspaceSlug  string `json:"workspace_slug,omitempty"`
	DeveloperID    string `json:"developer_id,omitempty"`
	DeveloperEmail string `json:"developer_email,omitempty"`
}

func configFilePath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("ZEL_CONFIG_PATH")); custom != "" {
		return custom, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".zel", "config.json"), nil
}

func loadConfig() (CLIConfig, error) {
	cfg := CLIConfig{
		APIURL: defaultControlPlaneURL,
	}

	path, err := configFilePath()
	if err != nil {
		return cfg, err
	}

	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("parse config %s: %w", path, err)
		}
	}

	if envURL := strings.TrimSpace(os.Getenv("ZEL_API_URL")); envURL != "" {
		cfg.APIURL = envURL
	}
	if envKey := strings.TrimSpace(os.Getenv("ZEL_API_KEY")); envKey != "" {
		cfg.APIKey = envKey
	}
	if cfg.APIURL == "" {
		cfg.APIURL = defaultControlPlaneURL
	}
	cfg.APIURL = strings.TrimRight(cfg.APIURL, "/")
	return cfg, nil
}

func saveConfig(cfg CLIConfig) (string, error) {
	path, err := configFilePath()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}

	cfg.APIURL = strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/")
	if cfg.APIURL == "" {
		cfg.APIURL = defaultControlPlaneURL
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", fmt.Errorf("write config %s: %w", path, err)
	}
	return path, nil
}
