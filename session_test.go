package satsavi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// fakeSatsavi issues numbered tokens and accepts only the latest valid one, on both the
// API and the Vault data plane.
type fakeSatsavi struct {
	api, vault *httptest.Server

	mu          sync.Mutex
	logins      int
	valid       string
	loginStatus int // non-zero: refuse logins with this status
	retryAfter  string
	refuseAll   bool
	hang        chan struct{} // non-nil: logins block until closed
	now         time.Time
}

func newFakeSatsavi(t *testing.T) (*fakeSatsavi, *Client) {
	t.Helper()
	f := &fakeSatsavi{now: time.Now()}
	f.vault = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !f.accepts(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"data":{"plaintext":%q}}`, base64.StdEncoding.EncodeToString([]byte("dek")))
	}))
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.vault.Certificate().Raw}))
	f.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/m2m/auth" {
			if !f.accepts(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`[]`))
			return
		}
		f.mu.Lock()
		hang := f.hang
		f.mu.Unlock()
		if hang != nil {
			<-hang
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.logins++
		if r.Header.Get("X-Vault-Token") != "" {
			t.Error("login must not send the previous token")
		}
		if f.loginStatus != 0 {
			if f.retryAfter != "" {
				w.Header().Set("Retry-After", f.retryAfter)
			}
			w.WriteHeader(f.loginStatus)
			return
		}
		f.valid = fmt.Sprintf("token-%d", f.logins)
		_ = json.NewEncoder(w).Encode(AuthResponse{
			VaultToken: f.valid, TTL: 3600, VaultAddr: f.vault.URL, VaultCACert: ca, KeyName: "key", ProjectID: "project",
		})
	}))
	t.Cleanup(f.api.Close)
	t.Cleanup(f.vault.Close)

	c := NewClient(f.api.URL)
	c.now = func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.now }
	if err := c.Login(context.Background(), "role", "secret"); err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (f *fakeSatsavi) accepts(r *http.Request) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.refuseAll && r.Header.Get("X-Vault-Token") == f.valid
}

func (f *fakeSatsavi) set(change func()) { f.mu.Lock(); defer f.mu.Unlock(); change() }

func (f *fakeSatsavi) advance(d time.Duration) { f.set(func() { f.now = f.now.Add(d) }) }

func (f *fakeSatsavi) wantLogins(t *testing.T, want int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logins != want {
		t.Fatalf("logins = %d, want %d", f.logins, want)
	}
}

func list(c *Client) error {
	_, err := c.ListSecrets(context.Background(), "project")
	return err
}

func TestRenewsBeforeExpiry(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(40 * time.Minute)
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 1)
	f.advance(10 * time.Minute) // 50 of 60 minutes
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 2)
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 2)
}

func TestRenewsAfterLongIdle(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(72 * time.Hour)
	f.set(func() { f.valid = "" })
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 2)
}

func TestRenewsRefusedToken(t *testing.T) {
	for name, call := range map[string]func(*Client) error{
		"api": list,
		"vault": func(c *Client) error {
			dek, err := c.VaultTransitDecrypt(context.Background(), "wrapped")
			if err == nil && string(dek) != "dek" {
				return fmt.Errorf("unexpected plaintext %q", dek)
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFakeSatsavi(t)
			f.advance(time.Minute)
			f.set(func() { f.valid = "" }) // revoked long before its TTL
			if err := call(c); err != nil {
				t.Fatal(err)
			}
			f.wantLogins(t, 2)
		})
	}
}

func TestPersistentRefusalDoesNotLoginEveryTime(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(time.Minute)
	f.set(func() { f.refuseAll = true })
	for i := 0; i < 5; i++ {
		if list(c) == nil {
			t.Fatal("expected an error")
		}
		if _, err := c.VaultTransitDecrypt(context.Background(), "wrapped"); err == nil {
			t.Fatal("expected an error")
		}
	}
	f.wantLogins(t, 2)
}

func TestRejectedCredential(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(2 * time.Hour)
	f.set(func() { f.loginStatus = http.StatusUnauthorized })
	for i := 0; i < 3; i++ {
		if err := list(c); !errors.Is(err, ErrCredentialRejected) {
			t.Fatalf("got %v, want ErrCredentialRejected", err)
		}
	}
	f.wantLogins(t, 2) // remembered, not hammered

	// A new credential takes effect at once.
	f.set(func() { f.loginStatus = 0 })
	if err := c.Login(context.Background(), "role", "new-secret"); err != nil {
		t.Fatal(err)
	}
	if err := list(c); err != nil {
		t.Fatal(err)
	}
}

func TestOutageDuringRenewalKeepsWorkingToken(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(50 * time.Minute)
	f.set(func() { f.loginStatus, f.retryAfter = http.StatusTooManyRequests, "60" })
	for i := 0; i < 3; i++ {
		if err := list(c); err != nil {
			t.Fatalf("token is still valid: %v", err)
		}
	}
	f.wantLogins(t, 2)

	f.advance(61 * time.Second)
	f.set(func() { f.loginStatus = 0 })
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 3)
}

func TestLoginErrorReportsRetryAfter(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.set(func() { f.loginStatus, f.retryAfter = http.StatusTooManyRequests, "42" })
	err := c.Login(context.Background(), "role", "secret")
	var loginErr *LoginError
	if !errors.As(err, &loginErr) || loginErr.StatusCode != 429 || loginErr.RetryAfter != 42*time.Second {
		t.Fatalf("unexpected error %#v", err)
	}
	if errors.Is(err, ErrCredentialRejected) {
		t.Fatal("a rate limit is not a rejected credential")
	}
}

func TestCallerDeadlineWhileLoginHangs(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(2 * time.Hour)
	hang := make(chan struct{})
	f.set(func() { f.hang = hang })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.ListSecrets(ctx, "project"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	f.set(func() { f.hang = nil })
	close(hang)
	// One caller running out of time must not fail the next one.
	if err := list(c); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentRequestsShareOneRenewal(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(2 * time.Hour)
	f.set(func() { f.valid = "" })
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := list(c); err != nil {
				t.Error(err)
			}
			if _, err := c.VaultTransitDecrypt(context.Background(), "wrapped"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	f.wantLogins(t, 2)
}

func TestTokenSetByCallerIsNotReplaced(t *testing.T) {
	f, c := newFakeSatsavi(t)
	f.advance(2 * time.Hour)
	c.VaultToken = "manual"
	if list(c) == nil {
		t.Fatal("expected the refused manual token to fail")
	}
	f.wantLogins(t, 1)
}

func TestRenewalKeepsOverriddenVaultAddr(t *testing.T) {
	f, c := newFakeSatsavi(t)
	c.VaultAddr = "https://tunnel.example"
	f.advance(50 * time.Minute)
	if err := list(c); err != nil {
		t.Fatal(err)
	}
	f.wantLogins(t, 2)
	if c.VaultAddr != "https://tunnel.example" {
		t.Fatalf("VaultAddr override lost: %s", c.VaultAddr)
	}
}
