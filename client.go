package satsavi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is the main Satsavi M2M SDK client (client-side crypto + private Vault data plane)
type Client struct {
	BaseURL     string
	VaultToken  string
	VaultAddr   string
	VaultCACert string
	KeyName     string
	ProjectID   string
	httpClient  *http.Client
	vaultHTTP   *http.Client
}

// ProjectKey describes the project-scoped public key used for client-side DEK wrapping.
type ProjectKey struct {
	PublicKey        string `json:"public_key"`
	KeyName          string `json:"key_name"`
	KeyVersion       int    `json:"key_version"`
	EncryptionFormat string `json:"encryption_format"`
}

// AuthResponse contains the authentication token, private data-plane address, and key metadata
type AuthResponse struct {
	VaultToken  string `json:"vault_token"`
	TTL         int    `json:"ttl"`
	VaultAddr   string `json:"vault_addr"`
	VaultCACert string `json:"vault_ca_cert"`
	KeyName     string `json:"key_name"`
	ProjectID   string `json:"project_id"`
}

// NewClient creates a new Satsavi SDK client
func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL:    baseURL,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

// NewClientWithProject binds the SDK to a specific project for key retrieval and secret access.
func NewClientWithProject(baseURL, projectID string) *Client {
	c := NewClient(baseURL)
	c.ProjectID = projectID
	return c
}

// Login authenticates using M2M AppRole credentials
func (c *Client) Login(ctx context.Context, roleID, secretID string) error {
	payload := map[string]string{
		"role_id":   roleID,
		"secret_id": secretID,
	}

	resp, err := c.doRequest(ctx, "POST", "/m2m/auth", payload)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authentication failed: status %d", resp.StatusCode)
	}

	var auth AuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
		return err
	}

	c.VaultToken = auth.VaultToken
	c.VaultAddr = auth.VaultAddr
	c.VaultCACert = auth.VaultCACert
	c.KeyName = auth.KeyName
	if auth.ProjectID != "" {
		c.ProjectID = auth.ProjectID
	}
	c.vaultHTTP = nil // rebuild TLS client with returned CA certificate
	return nil
}

// vaultClient returns an HTTP client that verifies the private Vault TLS endpoint.
func (c *Client) vaultClient() (*http.Client, error) {
	if c.vaultHTTP != nil {
		return c.vaultHTTP, nil
	}
	if c.VaultAddr == "" {
		return nil, fmt.Errorf("Vault data-plane address not provided by /m2m/auth")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if c.VaultCACert != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(c.VaultCACert)) {
			return nil, fmt.Errorf("invalid Vault CA certificate")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c.vaultHTTP = &http.Client{Timeout: 30 * time.Second, Transport: transport}
	return c.vaultHTTP, nil
}

// VaultTransitDecrypt decrypts a wrapped DEK directly against the private Vault
// data plane using the project-scoped runner token. Plaintext never reaches Satsavi backend.
func (c *Client) VaultTransitDecrypt(ctx context.Context, ciphertext string) ([]byte, error) {
	if c.VaultToken == "" || c.KeyName == "" {
		return nil, fmt.Errorf("SDK not authenticated or key name unavailable")
	}
	httpClient, err := c.vaultClient()
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(ciphertext, "vault:v") {
		ciphertext = "vault:v1:" + ciphertext
	}
	body, _ := json.Marshal(map[string]string{"ciphertext": ciphertext})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.VaultAddr+"/v1/transit/decrypt/"+c.KeyName, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Token", c.VaultToken)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Vault data-plane request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Vault transit decrypt failed: status %d", resp.StatusCode)
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// GetProjectKey retrieves the authenticated project's public key and metadata.
func (c *Client) GetProjectKey(ctx context.Context) (*ProjectKey, error) {
	path := "/m2m/public-key"
	if c.ProjectID != "" {
		path += "?project_id=" + c.ProjectID
	}
	resp, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get public key: status %d", resp.StatusCode)
	}
	var data ProjectKey
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

// GetPublicKey retrieves the RSA public key for client-side wrapping.
func (c *Client) GetPublicKey(ctx context.Context) (string, error) {
	key, err := c.GetProjectKey(ctx)
	if err != nil {
		return "", err
	}
	return key.PublicKey, nil
}

// Secret represents a Satsavi secret bundle
type Secret struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Notes            string      `json:"notes"`
	EntriesBlob      string      `json:"entries_blob"`
	WrappedKey       string      `json:"wrapped_key"`
	IV               string      `json:"iv"`
	Entries          []SecretKey `json:"entries,omitempty"`
	KeyName          string      `json:"key_name,omitempty"`
	KeyVersion       int         `json:"key_version,omitempty"`
	EncryptionFormat string      `json:"encryption_format,omitempty"`
}

// SecretKey contains metadata about a specific key within a bundle
type SecretKey struct {
	Key string `json:"key"`
}

// doRequest performs an authenticated HTTP request
func (c *Client) doRequest(ctx context.Context, method, path string, body interface{}) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyJSON, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewBuffer(bodyJSON)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	if c.VaultToken != "" {
		req.Header.Set("X-Vault-Token", c.VaultToken)
	}

	return c.httpClient.Do(req)
}
