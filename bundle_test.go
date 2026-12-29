package satsavi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestDecodeBundle(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    map[string]string
		wantErr bool
	}{
		{"object", `{"A":"1","B":""}`, map[string]string{"A": "1", "B": ""}, false},
		{"empty object", `{}`, map[string]string{}, false},
		{"admin panel list", `[{"key":"A","value":"1"},{"key":"B","value":""}]`, map[string]string{"A": "1", "B": ""}, false},
		{"list with leading space", " \n[{\"key\":\"A\",\"value\":\"1\"}]", map[string]string{"A": "1"}, false},
		{"list with a repeated key", `[{"key":"A","value":"1"},{"key":"A","value":"2"}]`, map[string]string{"A": "2"}, false},
		{"empty list", `[]`, map[string]string{}, false},
		{"keys named key and value", `{"key":"A","value":"1"}`, map[string]string{"key": "A", "value": "1"}, false},
		{"list entry without a key", `[{"value":"1"}]`, nil, true},
		{"list entry without a value", `[{"key":"A"}]`, nil, true},
		{"list of strings", `["A"]`, nil, true},
		{"null", `null`, map[string]string{}, false},
		{"not JSON", `A=1`, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeBundle([]byte(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// A bundle saved as a list by an older admin panel can be read and updated, and
// the update saves it back as an object.
func TestClient_AdminPanelListBundle(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubASN1, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubASN1})

	key := make([]byte, 32)
	res, err := Encrypt([]byte(`[{"key":"DB_PASSWORD","value":"s3cret"},{"key":"EMPTY","value":""}]`), key)
	if err != nil {
		t.Fatal(err)
	}

	var put CreateSecretRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/m2m/public-key":
			json.NewEncoder(w).Encode(map[string]string{"public_key": string(pubPEM)})
		case r.Method == http.MethodGet:
			json.NewEncoder(w).Encode(Secret{ID: "secret-id", EntriesBlob: res.CiphertextB64, IV: res.IVB64, WrappedKey: "dummy"})
		case r.Method == http.MethodPut:
			if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
				t.Errorf("bad PUT body: %v", err)
			}
			json.NewEncoder(w).Encode(Secret{ID: "secret-id"})
		}
	}))
	defer server.Close()

	client := NewClient(server.URL)
	vaultSrv, vaultCA := newMockVault(t, key)
	defer vaultSrv.Close()
	client.VaultAddr = vaultSrv.URL
	client.VaultCACert = vaultCA
	client.VaultToken = "test-token"
	client.KeyName = "mock-key"

	got, err := client.GetSecret(context.Background(), "secret-id")
	if err != nil {
		t.Fatalf("GetSecret failed: %v", err)
	}
	if want := map[string]string{"DB_PASSWORD": "s3cret", "EMPTY": ""}; !reflect.DeepEqual(got, want) {
		t.Fatalf("GetSecret = %v, want %v", got, want)
	}

	if _, err := client.UpdateSecret(context.Background(), "project-id", "secret-id", "name", map[string]string{"NEW": "v"}); err != nil {
		t.Fatalf("UpdateSecret failed: %v", err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(put.WrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.DecryptOAEP(sha256.New(), nil, privateKey, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Decrypt(put.EntriesBlob, put.IV, newKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"DB_PASSWORD":"s3cret","EMPTY":"","NEW":"v"}`; plaintext != want {
		t.Errorf("saved bundle = %s, want %s", plaintext, want)
	}
}

func TestClient_CreateSecret_NilDataStoresEmptyObject(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubASN1, _ := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubASN1})

	var post CreateSecretRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/m2m/public-key":
			json.NewEncoder(w).Encode(map[string]string{"public_key": string(pubPEM)})
		case r.Method == http.MethodGet:
			json.NewEncoder(w).Encode([]Secret{})
		case r.Method == http.MethodPost:
			if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
				t.Errorf("bad POST body: %v", err)
			}
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(Secret{ID: "secret-id"})
		}
	}))
	defer server.Close()

	if _, err := NewClient(server.URL).CreateSecret(context.Background(), "project-id", "empty", nil); err != nil {
		t.Fatalf("CreateSecret failed: %v", err)
	}
	wrapped, err := base64.StdEncoding.DecodeString(post.WrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), nil, privateKey, wrapped, nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := Decrypt(post.EntriesBlob, post.IV, key)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext != "{}" {
		t.Errorf("saved bundle = %s, want {}", plaintext)
	}
}
