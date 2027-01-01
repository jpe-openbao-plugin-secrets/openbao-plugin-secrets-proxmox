// SPDX-License-Identifier: Apache-2.0

package proxmox

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pve "github.com/luthermonson/go-proxmox"
	"github.com/openbao/openbao/api/v2"
	"github.com/stretchr/testify/require"
)

func TestThreeNodes(t *testing.T) {
	bao := os.Getenv("BAO_TEST_BINARY")
	if bao == "" {
		t.Skip("set BAO_TEST_BINARY to run real plugin registration and raft tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	pluginDir := filepath.Join(dir, "plugins")
	require.NoError(t, os.Mkdir(pluginDir, 0700))
	pluginName, digest := buildIntegrationPlugin(t, ctx, pluginDir)
	freeAddress := func() string {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		address := listener.Addr().String()
		require.NoError(t, listener.Close())
		return address
	}
	apiAddresses, clusterAddresses := make([]string, 3), make([]string, 3)
	servers, outputs := make([]*exec.Cmd, 0, 3), make([]*bytes.Buffer, 0, 3)
	startServer := func(configFile string) {
		server := exec.CommandContext(ctx, bao, "server", "-config="+configFile)
		server.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}
		output := &bytes.Buffer{}
		server.Stdout, server.Stderr = output, output
		require.NoError(t, server.Start())
		servers, outputs = append(servers, server), append(outputs, output)
	}
	t.Cleanup(func() {
		for i, server := range servers {
			_ = server.Process.Kill()
			_ = server.Wait()
			output := outputs[i].String()
			if t.Failed() || strings.Contains(output, "panic") || strings.Contains(output, "error rolling back") {
				t.Errorf("node n%d output contains a panic or mount k rollback error:\n%s", i+1, output)
			}
		}
	})
	for i := range apiAddresses {
		apiAddresses[i], clusterAddresses[i] = freeAddress(), freeAddress()
		nodeID := fmt.Sprintf("n%d", i+1)
		config := fmt.Sprintf(`storage "raft" {
  path = %q
  node_id = %q
}
listener "tcp" {
  address = %q
  cluster_address = %q
  tls_disable = true
}
api_addr = %q
cluster_addr = %q
plugin_directory = %q
disable_mlock = true
`, filepath.Join(dir, nodeID), nodeID, apiAddresses[i], clusterAddresses[i], "http://"+apiAddresses[i], "https://"+clusterAddresses[i], pluginDir)
		configFile := filepath.Join(dir, nodeID+".hcl")
		require.NoError(t, os.WriteFile(configFile, []byte(config), 0600))
		if i == 0 {
			startServer(configFile)
		}
	}
	clients := make([]*api.Client, 3)
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for i := range clients {
		client, err := api.NewClient(&api.Config{Address: "http://" + apiAddresses[i], HttpClient: &http.Client{Timeout: 8 * time.Minute}, DisableEnvironment: true})
		require.NoError(t, err)
		clients[i] = client
	}
	waitForOpenBao(t, ctx, clients[0], poll)
	initialized, err := clients[0].Logical().WriteWithContext(ctx, "sys/init", map[string]interface{}{"secret_shares": 1, "secret_threshold": 1})
	require.NoError(t, err, "node n1 initialization")
	require.NotNil(t, initialized)
	key := initialized.Data["keys"].([]interface{})[0].(string)
	rootToken := initialized.Data["root_token"].(string)
	_, err = clients[0].Logical().WriteWithContext(ctx, "sys/unseal", map[string]interface{}{"key": key})
	require.NoError(t, err, "node n1 unseal")
	clients[0].SetToken(rootToken)
	for i := 1; i < len(clients); i++ {
		nodeID := fmt.Sprintf("n%d", i+1)
		startServer(filepath.Join(dir, nodeID+".hcl"))
		waitForOpenBao(t, ctx, clients[i], poll)
		_, err = clients[i].Logical().WriteWithContext(ctx, "sys/storage/raft/join", map[string]interface{}{"leader_api_addr": "http://" + apiAddresses[0]})
		require.NoError(t, err, fmt.Sprintf("node n%d raft join", i+1))
		_, err = clients[i].Logical().WriteWithContext(ctx, "sys/unseal", map[string]interface{}{"key": key})
		require.NoError(t, err, fmt.Sprintf("node n%d unseal", i+1))
		clients[i].SetToken(rootToken)
	}
	voterDeadline := time.After(30 * time.Second)
	for {
		configuration, err := clients[0].Logical().ReadWithContext(ctx, "sys/storage/raft/configuration")
		if err == nil && configuration != nil {
			servers := configuration.Data["config"].(map[string]interface{})["servers"].([]interface{})
			if len(servers) == 3 && servers[0].(map[string]interface{})["voter"] == true &&
				servers[1].(map[string]interface{})["voter"] == true && servers[2].(map[string]interface{})["voter"] == true {
				break
			}
		}
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for three raft voters")
		case <-voterDeadline:
			t.Fatal("three raft nodes did not become voters")
		case <-poll.C:
		}
	}
	require.NoError(t, clients[0].Sys().RegisterPluginWithContext(ctx, &api.RegisterPluginInput{Name: pluginName, Type: api.PluginTypeSecrets, Command: pluginName, SHA256: digest}))
	require.NoError(t, clients[0].Sys().MountWithContext(ctx, "k", &api.MountInput{Type: pluginName}))
	fixture := newLifecycleFixture(t)
	_, err = clients[0].Logical().WriteWithContext(ctx, "k/config", fixture.configData())
	require.NoError(t, err, "configuration write")
	_, err = clients[0].Logical().WriteWithContext(ctx, "k/roles/t", roleData())
	require.NoError(t, err)
	leaderIndex := func() int {
		for i, client := range clients {
			if leader, err := client.Logical().ReadWithContext(ctx, "sys/leader"); err == nil && leader != nil && leader.Data["is_self"] == true {
				return i
			}
		}
		return -1
	}
	moveActive := func(original int) int {
		for attempt := 0; attempt < 6; attempt++ {
			current := leaderIndex()
			if current >= 0 && current != original {
				return current
			}
			if current >= 0 {
				_, _ = clients[current].Logical().WriteWithContext(ctx, "sys/step-down", map[string]interface{}{})
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for an active node change")
			case <-time.After(2 * time.Second):
			}
		}
		if current := leaderIndex(); current >= 0 && current != original {
			return current
		}
		t.Fatal("step-down did not move the active node after six attempts")
		return -1
	}
	waitForTokenCount := func(want int) {
		deadline := time.After(15 * time.Second)
		for fixture.tokenCount() != want {
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for token cleanup")
			case <-deadline:
				t.Fatalf("fixture token count did not become %d", want)
			case <-poll.C:
			}
		}
	}
	waitForStaticRotation := func(client *api.Client, previous string, wantTokens int) {
		deadline := time.After(150 * time.Second)
		for {
			if fixture.tokenCount() != wantTokens {
				t.Fatalf("static rotation left %d fixture tokens, want %d", fixture.tokenCount(), wantTokens)
			}
			current, err := client.Logical().ReadWithContext(ctx, "k/static-creds/s")
			if err == nil && current != nil {
				if id, ok := current.Data["token_id_full"].(string); ok && id != "" && id != previous && fixture.tokenCount() == wantTokens {
					return
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for static credential rotation")
			case <-deadline:
				t.Fatal("static credential did not rotate before its deadline")
			case <-poll.C:
			}
		}
	}
	active := leaderIndex()
	require.GreaterOrEqual(t, active, 0, "no active node after raft became ready")
	standby := (active + 1) % len(clients)
	before := fixture.tokenCount()
	lease, err := clients[standby].Logical().ReadWithContext(ctx, "k/creds/t")
	require.NoError(t, err)
	require.NotNil(t, lease)
	require.NotEmpty(t, lease.LeaseID)
	require.Equal(t, before+1, fixture.tokenCount())
	require.NoError(t, clients[standby].Sys().RevokeWithContext(ctx, lease.LeaseID))
	waitForTokenCount(0)
	keptLease, err := clients[active].Logical().ReadWithContext(ctx, "k/creds/t")
	require.NoError(t, err)
	require.NotNil(t, keptLease)
	require.NotEmpty(t, keptLease.LeaseID)
	require.Equal(t, 1, fixture.tokenCount())
	staticRole := staticData()
	staticRole["rotation_period"] = "60s"
	_, err = clients[active].Logical().WriteWithContext(ctx, "k/static-roles/s", staticRole)
	require.NoError(t, err, "static role write")
	static, err := clients[active].Logical().ReadWithContext(ctx, "k/static-creds/s")
	require.NoError(t, err)
	require.NotNil(t, static)
	require.NotEmpty(t, static.Data["token_id_full"])
	require.Equal(t, 2, fixture.tokenCount())
	waitForStaticRotation(clients[active], static.Data["token_id_full"].(string), 2)
	active = moveActive(active)
	require.NoError(t, clients[active].Sys().RevokeWithContext(ctx, keptLease.LeaseID))
	waitForTokenCount(1)
	staticAfterMove, err := clients[active].Logical().ReadWithContext(ctx, "k/static-creds/s")
	require.NoError(t, err)
	require.NotNil(t, staticAfterMove)
	require.Equal(t, 1, fixture.tokenCount())
	waitForStaticRotation(clients[active], staticAfterMove.Data["token_id_full"].(string), 1)
	fixture.mu.Lock()
	fixture.acl = append(fixture.acl, &pve.ACL{Path: "/", RoleID: "Administrator", Type: "token", UGID: "manager@pve!engine", Propagate: true})
	fixture.mu.Unlock()
	_, err = clients[active].Logical().WriteWithContext(ctx, "k/config/rotate-root", map[string]interface{}{})
	require.NoError(t, err, "native management rotation")
	require.Equal(t, 1, managementTokens(fixture))
	active = moveActive(active)
	finalLease, err := clients[active].Logical().ReadWithContext(ctx, "k/creds/t")
	require.NoError(t, err)
	require.NotNil(t, finalLease)
	require.NotEmpty(t, finalLease.LeaseID)
	require.Equal(t, 1, managementTokens(fixture))
}
