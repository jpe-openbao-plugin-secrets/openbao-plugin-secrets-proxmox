// SPDX-License-Identifier: Apache-2.0

package proxmox

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/helper/consts"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// otherNode starts a second engine on the same storage, as another OpenBao node does.
func otherNode(t *testing.T, b *backend, s logical.Storage, state consts.ReplicationState) *backend {
	t.Helper()
	system := *b.System().(*logical.StaticSystemView)
	system.ReplicationStateVal = state
	conf := logical.TestBackendConfig()
	conf.StorageView, conf.System = s, &system
	node, err := Factory(context.Background(), conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { node.Cleanup(context.Background()) })
	return node.(*backend)
}

func managementTokens(f *lifecycleFixture) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokens["manager@pve"])
}

func TestStandbyChangesNothing(t *testing.T) {
	b, s, f := setupRootRotation(t)
	issued := request(t, b, s, logical.ReadOperation, "creds/reader", nil)
	requireSuccess(t, issued)
	requireSuccess(t, request(t, b, s, logical.UpdateOperation, "static-roles/reader", staticData()))
	// An unfinished rotation of the active node: the replacement exists, its commit does not.
	if _, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "static-roles/reader",
		Storage: rejectStaticStorage{s}, Data: map[string]interface{}{"rotation_period": "2h"}}); err == nil {
		t.Fatal("expected an unfinished rotation")
	}
	if f.tokenCount() != 3 {
		t.Fatal("test did not leave a replacement behind")
	}
	f.mu.Lock()
	before := f.changes
	f.mu.Unlock()
	for name, state := range map[string]consts.ReplicationState{
		"standby": consts.ReplicationPerformanceStandby, "secondary": consts.ReplicationPerformanceSecondary,
	} {
		t.Run(name, func(t *testing.T) {
			node := otherNode(t, b, s, state)
			for _, op := range []logical.Operation{logical.RenewOperation, logical.RevokeOperation} {
				if _, err := operateLease(node, s, issued, op); !errors.Is(err, logical.ErrReadOnly) {
					t.Errorf("%s was not forwarded: %v", op, err)
				}
			}
			for _, call := range []struct {
				path string
				op   logical.Operation
				data map[string]interface{}
			}{
				{"creds/reader", logical.ReadOperation, nil},
				{"static-creds/reader", logical.ReadOperation, nil},
				{"config", logical.UpdateOperation, f.configData()},
				{"config/rotate-root", logical.UpdateOperation, nil},
				{"roles/reader", logical.UpdateOperation, roleData()},
				{"roles/reader", logical.DeleteOperation, nil},
				{"static-roles/reader", logical.UpdateOperation, staticData()},
				{"static-roles/reader", logical.DeleteOperation, nil},
			} {
				_, err := node.HandleRequest(context.Background(), &logical.Request{Operation: call.op, Path: call.path, Storage: s, Data: call.data})
				if !errors.Is(err, logical.ErrReadOnly) { // OpenBao sends the call to the active node
					t.Errorf("%s %s was not forwarded: %v", call.op, call.path, err)
				}
			}
			resp, err := node.HandleRequest(context.Background(), &logical.Request{Operation: logical.RollbackOperation, Storage: s, Data: map[string]interface{}{"immediate": true}})
			if err != nil || !resp.IsError() || !strings.Contains(resp.Error().Error(), logical.ErrReadOnly.Error()) {
				t.Errorf("recovery ran on a read-only node: %v %v", resp, err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.changes != before {
				t.Fatalf("a read-only node sent %d changes to Proxmox", f.changes-before)
			}
		})
	}
	restartedRollback(t, b, s)
	if f.tokenCount() != 2 {
		t.Fatal("the active node did not finish the recovery")
	}
}

func TestNodeTakesOverAfterRotationElsewhere(t *testing.T) {
	b, s, f := setupRootRotation(t)
	issued := request(t, b, s, logical.ReadOperation, "creds/reader", nil)
	requireSuccess(t, issued)
	other := otherNode(t, b, s, 0)
	requireSuccess(t, request(t, other, s, logical.UpdateOperation, "config/rotate-root", nil))
	b.InvalidateKey(context.Background(), "config") // OpenBao tells every node about the changed key
	if _, err := operateLease(b, s, issued, logical.RevokeOperation); err != nil {
		t.Fatalf("lease of the first node: %v", err)
	}
	requireSuccess(t, request(t, b, s, logical.ReadOperation, "creds/reader", nil))
	if managementTokens(f) != 1 || f.tokenCount() != 1 {
		t.Fatal("unexpected tokens after the takeover")
	}
}

func TestLostAnswerLeavesNoToken(t *testing.T) {
	for path, op := range map[string]logical.Operation{
		"creds/reader": logical.ReadOperation, "static-roles/reader": logical.UpdateOperation, "config/rotate-root": logical.UpdateOperation,
	} {
		t.Run(path, func(t *testing.T) {
			b, s, f := setupRootRotation(t)
			var data map[string]interface{}
			if strings.HasPrefix(path, "static") {
				data = staticData()
			}
			f.mu.Lock()
			f.loseAnswer = "/access/users/"
			f.mu.Unlock()
			resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s, Data: data})
			if err == nil || resp != nil {
				t.Fatal("a lost answer was reported as success")
			}
			f.mu.Lock()
			lost := f.loseAnswer == ""
			f.mu.Unlock()
			if !lost {
				t.Fatal("the test lost no answer")
			}
			restartedRollback(t, b, s)
			wal, err := framework.ListWAL(context.Background(), s)
			if err != nil || len(wal) != 0 || f.tokenCount() != 0 || managementTokens(f) != 1 {
				t.Fatalf("%d tokens, %d management tokens, %d recovery records are left", f.tokenCount(), managementTokens(f), len(wal))
			}
		})
	}
}

// lateErrorStorage writes the configuration, but reports a failure.
type lateErrorStorage struct{ logical.Storage }

func (s lateErrorStorage) Put(ctx context.Context, entry *logical.StorageEntry) error {
	if err := s.Storage.Put(ctx, entry); err != nil || entry.Key != "config" {
		return err
	}
	return errors.New("synthetic late storage failure")
}

func TestLateStorageErrorKeepsTheEngineWorking(t *testing.T) {
	t.Run("rotate-root", func(t *testing.T) {
		b, s, f := setupRootRotation(t)
		if _, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "config/rotate-root", Storage: lateErrorStorage{s}}); err == nil {
			t.Fatal("expected a storage error")
		}
		requireSuccess(t, request(t, b, s, logical.UpdateOperation, "config/rotate-root", nil)) // finishes the first one
		requireSuccess(t, request(t, b, s, logical.ReadOperation, "creds/reader", nil))
		if managementTokens(f) != 1 {
			t.Fatal("the old management token is still there")
		}
	})
	t.Run("config", func(t *testing.T) {
		b, s, f := setupLifecycle(t)
		f.mu.Lock()
		f.tokens["manager@pve"]["second"] = f.tokens["manager@pve"]["engine"]
		f.secrets["manager@pve!second"] = "synthetic-second-sentinel"
		f.mu.Unlock()
		if _, err := b.HandleRequest(context.Background(), &logical.Request{Operation: logical.UpdateOperation, Path: "config", Storage: lateErrorStorage{s},
			Data: map[string]interface{}{"token_id": "manager@pve!second", "token_secret": "synthetic-second-sentinel"}}); err == nil {
			t.Fatal("expected a storage error")
		}
		f.mu.Lock()
		delete(f.secrets, "manager@pve!engine")
		f.mu.Unlock()
		requireSuccess(t, request(t, b, s, logical.ReadOperation, "creds/reader", nil))
	})
}

func TestRevokeWhenTokenIsGone(t *testing.T) {
	for _, gone := range []string{"token", "user"} {
		t.Run(gone, func(t *testing.T) {
			b, s, f := setupLifecycle(t)
			issued := request(t, b, s, logical.ReadOperation, "creds/reader", nil)
			requireSuccess(t, issued)
			f.mu.Lock()
			delete(f.tokens, "reader@pve")
			if gone == "user" {
				delete(f.users, "reader@pve")
			}
			f.mu.Unlock()
			if _, err := operateLease(b, s, issued, logical.RevokeOperation); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.acl) != 0 || len(f.roles) != 2 {
				t.Fatal("revocation left the ACL or the role behind")
			}
		})
	}
}

func TestReadsDuringRotations(t *testing.T) {
	b, s, f := setupRootRotation(t)
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Go(func() {
			op, path := logical.ReadOperation, "creds/reader"
			if i%6 == 0 {
				op, path = logical.UpdateOperation, "config/rotate-root"
			}
			resp, err := b.HandleRequest(context.Background(), &logical.Request{Operation: op, Path: path, Storage: s})
			if err != nil || resp.IsError() {
				t.Errorf("%s: %v %v", path, resp, err)
			}
		})
	}
	wg.Wait()
	if managementTokens(f) != 1 || f.tokenCount() != 20 {
		t.Fatalf("%d management tokens and %d tokens", managementTokens(f), f.tokenCount())
	}
}
