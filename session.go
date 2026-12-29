package satsavi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// ErrCredentialRejected is returned (wrapped) when Satsavi refuses the Role ID and
// Secret ID: the credential has expired, was revoked, or is wrong. Retrying does not
// help; the service needs a new credential.
var ErrCredentialRejected = errors.New("machine credential rejected (expired, revoked or incorrect)")

// LoginError describes a login that the API answered with an error status.
type LoginError struct {
	StatusCode int
	// RetryAfter is how long the API asked to wait, or zero if it did not say.
	RetryAfter time.Duration
}

func (e *LoginError) Error() string {
	return fmt.Sprintf("authentication failed: status %d", e.StatusCode)
}

// Unwrap lets errors.Is(err, ErrCredentialRejected) recognise a refused credential.
func (e *LoginError) Unwrap() error {
	if e.StatusCode == http.StatusUnauthorized {
		return ErrCredentialRejected
	}
	return nil
}

const (
	// proactiveLoginTimeout bounds a renewal made while the current token still works,
	// so that a slow login endpoint does not hold up a request that could go ahead.
	proactiveLoginTimeout = 5 * time.Second
	// minTokenAge stops a persistently refused request from logging in on every call:
	// a token this new is not the reason for the refusal.
	minTokenAge = 10 * time.Second

	loginRetryDelay    = 5 * time.Second
	rejectedRetryDelay = 30 * time.Second
	maxRetryDelay      = 5 * time.Minute
)

// session is the renewal state kept after Login. Fields are guarded by Client.mu.
type session struct {
	roleID, secretID string
	auth             AuthResponse // as last returned by the API
	issuedAt         time.Time

	// After a failed renewal, no other is tried before retryAt.
	retryAt time.Time
	lastErr error
}

// renewDue reports whether 80% of the token's lifetime has passed.
func (s *session) renewDue(now time.Time) bool {
	ttl := time.Duration(s.auth.TTL) * time.Second
	return ttl > 0 && now.Sub(s.issuedAt) >= ttl*8/10
}

func (s *session) expired(now time.Time) bool {
	ttl := time.Duration(s.auth.TTL) * time.Second
	return ttl > 0 && now.Sub(s.issuedAt) >= ttl
}

// Login authenticates using M2M AppRole credentials.
//
// The client keeps the credentials in memory and logs in again when its token is about
// to expire or is refused, so a long-running service calls Login once. If the credential
// itself has expired or been revoked, requests fail with ErrCredentialRejected.
func (c *Client) Login(ctx context.Context, roleID, secretID string) error {
	if err := c.lockRenewal(ctx); err != nil {
		return err
	}
	defer c.unlockRenewal()

	auth, err := c.authenticate(ctx, roleID, secretID)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.session = &session{roleID: roleID, secretID: secretID, auth: *auth, issuedAt: c.now()}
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

// authenticate exchanges a credential for a token without changing the client.
func (c *Client) authenticate(ctx context.Context, roleID, secretID string) (*AuthResponse, error) {
	resp, err := c.send(ctx, http.MethodPost, "/m2m/auth", map[string]string{
		"role_id":   roleID,
		"secret_id": secretID,
	}, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		loginErr := &LoginError{StatusCode: resp.StatusCode}
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			loginErr.RetryAfter = time.Duration(secs) * time.Second
		}
		return nil, loginErr
	}
	var auth AuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&auth); err != nil {
		return nil, fmt.Errorf("invalid authentication response: %w", err)
	}
	if auth.VaultToken == "" {
		return nil, errors.New("authentication response contains no token")
	}
	return &auth, nil
}

// token returns a token to send, first renewing one that is about to expire.
func (c *Client) token(ctx context.Context) (string, error) {
	c.mu.Lock()
	current, s := c.VaultToken, c.session
	due := s != nil && current == s.auth.VaultToken && s.renewDue(c.now())
	expired := due && s.expired(c.now())
	c.mu.Unlock()
	if !due {
		return current, nil
	}
	if expired {
		return c.renew(ctx, current, false)
	}

	// The token still works, so a failed or slow renewal must not fail the request.
	renewCtx, cancel := context.WithTimeout(ctx, proactiveLoginTimeout)
	defer cancel()
	if renewed, err := c.renew(renewCtx, current, true); err == nil {
		return renewed, nil
	}
	return current, ctx.Err()
}

// renewRefused returns a replacement for a token that a server refused, or ok=false if
// logging in again would not help.
func (c *Client) renewRefused(ctx context.Context, refused string) (token string, ok bool, err error) {
	c.mu.Lock()
	s := c.session
	replaceable := s != nil && (refused != s.auth.VaultToken || c.now().Sub(s.issuedAt) >= minTokenAge)
	manual := s != nil && c.VaultToken != s.auth.VaultToken // set by the caller, not by Login
	c.mu.Unlock()
	if !replaceable || manual {
		return "", false, nil
	}
	token, err = c.renew(ctx, refused, false)
	return token, err == nil, err
}

// renew logs in again unless another goroutine has already replaced the stale token.
//
// A failure is remembered for a short while so that requests do not each try to log in.
// Running out of the caller's own time is not remembered, unless ownDeadline says that
// the deadline was set by the client itself.
func (c *Client) renew(ctx context.Context, stale string, ownDeadline bool) (string, error) {
	if err := c.lockRenewal(ctx); err != nil {
		return "", err
	}
	defer c.unlockRenewal()

	c.mu.Lock()
	s, current := c.session, c.VaultToken
	if current != stale {
		c.mu.Unlock()
		return current, nil
	}
	if s.lastErr != nil && c.now().Before(s.retryAt) {
		err := s.lastErr
		c.mu.Unlock()
		return "", err
	}
	roleID, secretID := s.roleID, s.secretID
	c.mu.Unlock()

	auth, err := c.authenticate(ctx, roleID, secretID)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		err = fmt.Errorf("failed to renew Satsavi session: %w", err)
		if ctx.Err() == nil || (ownDeadline && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
			s.lastErr, s.retryAt = err, c.now().Add(retryDelay(err))
		}
		return "", err
	}

	// The project and key belong to the credential and cannot change. The data-plane
	// address and CA can, but keep any value the caller has overridden since Login.
	if c.VaultAddr == s.auth.VaultAddr {
		c.VaultAddr = auth.VaultAddr
	}
	if c.VaultCACert == s.auth.VaultCACert && c.VaultCACert != auth.VaultCACert {
		c.VaultCACert = auth.VaultCACert
		c.vaultHTTP = nil
	}
	c.VaultToken = auth.VaultToken
	s.auth, s.issuedAt = *auth, c.now()
	s.lastErr, s.retryAt = nil, time.Time{}
	return auth.VaultToken, nil
}

func retryDelay(err error) time.Duration {
	delay := loginRetryDelay
	if errors.Is(err, ErrCredentialRejected) {
		delay = rejectedRetryDelay
	}
	var loginErr *LoginError
	if errors.As(err, &loginErr) && loginErr.RetryAfter > 0 {
		delay = loginErr.RetryAfter
	}
	return min(delay, maxRetryDelay)
}

// lockRenewal lets one goroutine log in at a time; the others wait for its result or
// for their own context.
func (c *Client) lockRenewal(ctx context.Context) error {
	select {
	case c.renewal <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *Client) unlockRenewal() { <-c.renewal }

// discard releases the connection of a response that will not be used.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
}
