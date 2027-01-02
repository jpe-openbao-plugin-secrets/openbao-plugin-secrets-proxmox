// SPDX-License-Identifier: Apache-2.0

package proxmox

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	pve "github.com/luthermonson/go-proxmox"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestRevocationRequiresUnauthorized(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		t.Cleanup(server.Close)
		client := server.Client()
		client.Transport = statusTransport{base: client.Transport}
		resp, err := client.Get(server.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || pve.IsNotAuthorized(err) != (status == http.StatusUnauthorized) {
			t.Errorf("unexpected revocation result for HTTP %d: %v", status, err)
		}
		if got := pveError("probe", err).Error(); !strings.Contains(got, "denied") {
			t.Fatalf("HTTP %d: %s", status, got)
		}
	}
}

func TestAcceptance(t *testing.T) {
	if os.Getenv("BAO_ACC") != "1" {
		t.Skip("set BAO_ACC=1 to run against a real Proxmox node")
	}

	values := map[string]string{
		"PROXMOX_ENDPOINT":     os.Getenv("PROXMOX_ENDPOINT"),
		"PROXMOX_TOKEN_ID":     os.Getenv("PROXMOX_TOKEN_ID"),
		"PROXMOX_TOKEN_SECRET": os.Getenv("PROXMOX_TOKEN_SECRET"),
	}
	for name, value := range values {
		if strings.TrimSpace(value) == "" {
			t.Fatalf("required environment variable %s is empty", name)
		}
	}

	configData := map[string]interface{}{
		"endpoint": values["PROXMOX_ENDPOINT"], "token_id": values["PROXMOX_TOKEN_ID"], "token_secret": values["PROXMOX_TOKEN_SECRET"],
	}
	if ca := os.Getenv("PROXMOX_CA_CERT"); ca != "" {
		configData["ca_cert"] = ca
	}
	b, storage := newTestBackend(t)
	ctx := context.Background()
	var issued *logical.Response
	roleName := fmt.Sprintf("acceptance-%d", time.Now().UnixNano())
	roleCreated := false
	t.Cleanup(func() {
		if roleCreated {
			if _, err := b.HandleRequest(ctx, &logical.Request{Operation: logical.DeleteOperation, Path: "roles/" + roleName, Storage: storage}); err != nil {
				t.Error("acceptance role cleanup failed")
			}
		}
		if issued != nil && issued.Secret != nil {
			if _, err := operateLease(b, storage, issued, logical.RevokeOperation); err != nil {
				t.Error("acceptance lease cleanup failed")
			}
		}
	})

	call := func(operation logical.Operation, path string, data map[string]interface{}) *logical.Response {
		resp, err := b.HandleRequest(ctx, &logical.Request{Operation: operation, Path: path, Storage: storage, Data: data})
		if err != nil || (resp != nil && resp.IsError()) {
			t.Fatalf("acceptance step %s %s failed", operation, path)
		}
		return resp
	}
	call(logical.CreateOperation, "config", configData)
	cfg, err := readConfig(ctx, storage)
	if err != nil || cfg == nil {
		t.Fatal("acceptance configuration was not stored")
	}
	user := fmt.Sprintf("bao-acceptance-%d@pve", time.Now().UnixNano())
	roleData := map[string]interface{}{
		"user": user, "auto_create_user": true, "pve_role": "PVEAuditor", "acl_path": "/", "propagate": false,
		"ttl": "600s", "max_ttl": "600s",
	}
	call(logical.CreateOperation, "roles/"+roleName, roleData)
	roleCreated = true
	issued = call(logical.ReadOperation, "creds/"+roleName, nil)
	if issued == nil || issued.Secret == nil {
		t.Fatal("acceptance credential lease is missing")
	}
	tokenID, tokenOK := issued.Data["token_id_full"].(string)
	tokenSecret, secretOK := issued.Data["secret"].(string)
	if !tokenOK || tokenID == "" || !secretOK || tokenSecret == "" {
		t.Fatal("acceptance credential fields are missing")
	}

	issuedConfig := *cfg
	issuedConfig.TokenID, issuedConfig.TokenSecret = tokenID, tokenSecret
	issuedClient, err := newPVEClient(&issuedConfig)
	if err != nil {
		t.Fatal("acceptance token client initialization failed")
	}
	defer issuedClient.transport.CloseIdleConnections()
	if version, err := issuedClient.api.Version(ctx); err != nil || version == nil {
		t.Fatal("issued token was not accepted by the Proxmox version endpoint")
	}
	if resp, err := operateLease(b, storage, issued, logical.RevokeOperation); err != nil || (resp != nil && resp.IsError()) {
		t.Fatal("acceptance lease revocation failed")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		_, err := issuedClient.api.Version(probeCtx)
		if pve.IsNotAuthorized(err) {
			break
		}
		if err != nil {
			t.Fatal("acceptance token refusal could not be verified")
		}
		select {
		case <-probeCtx.Done():
			t.Fatal("revoked acceptance token remained accepted for 60 seconds")
		case <-ticker.C:
		}
	}
}
