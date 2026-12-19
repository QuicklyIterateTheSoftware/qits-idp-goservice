package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
)

func callWithBasic(t *testing.T, env *testkit.Env, clientID, secret, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, env.URL+path, reader)
	req.Header.Set("Authorization", basicHeader(clientID, secret))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestProjectAgentTokenReclaimOnlyAfterOwnerDeleted(t *testing.T) {
	const (
		oldOwner  = "dev-qits-agents"
		oldSecret = "old-owner-secret"
		newOwner  = "dev-qits-workspaces-goservice"
		newSecret = "new-owner-secret"
		ctxID     = "qits-developer"
	)
	env := testkit.Start(t, testkit.Options{
		Adopt: map[string]string{
			oldOwner: oldSecret,
			newOwner: newSecret,
		},
	})
	reqBody := map[string]any{
		"contextKind": "project-agent",
		"contextId":   ctxID,
		"claims":      map[string]string{"project": "8273c743-e0bb-4d93-90d4-391aa10d9151"},
		"gitRefs":     []string{},
	}

	// 1. Old owner commissions fixed-subject token.
	status, minted := callWithBasic(t, env, oldOwner, oldSecret, http.MethodPost, "/idp/api/tokens", reqBody)
	if status != http.StatusCreated {
		t.Fatalf("old owner commission: status %d, body %v", status, minted)
	}
	tokenID, _ := minted["tokenId"].(string)
	oldToken, _ := minted["token"].(string)
	if tokenID == "" || oldToken == "" {
		t.Fatalf("missing tokenId/token in %v", minted)
	}

	// 2. While old owner still exists as a live service client, new owner gets 409 Conflict.
	status, conflict := callWithBasic(t, env, newOwner, newSecret, http.MethodPost, "/idp/api/tokens", reqBody)
	if status != http.StatusConflict {
		t.Fatalf("expected 409 while old owner is live, got %d: %v", status, conflict)
	}

	// 3. Delete old owner service client (simulating retiring qits-agents), leaving orphaned idp_token row.
	if err := env.ServiceClients.Delete(context.Background(), oldOwner, newOwner); err != nil {
		t.Fatalf("delete old owner service client: %v", err)
	}

	// 4. New owner now succeeds, rotates the token, and adopts ownership.
	status, reclaimed := callWithBasic(t, env, newOwner, newSecret, http.MethodPost, "/idp/api/tokens", reqBody)
	if status != http.StatusCreated {
		t.Fatalf("reclaim after owner deletion: status %d, body %v", status, reclaimed)
	}
	if reclaimed["tokenId"] != tokenID {
		t.Fatalf("reclaimed tokenId = %v, want preserved %s", reclaimed["tokenId"], tokenID)
	}
	newToken, _ := reclaimed["token"].(string)
	if newToken == "" || newToken == oldToken {
		t.Fatalf("expected rotated opaque token value")
	}

	// 5. New owner can call ReplaceGitRefs on the reclaimed token.
	status, updated := callWithBasic(t, env, newOwner, newSecret, http.MethodPut, "/idp/api/tokens/"+tokenID+"/git-refs", map[string]any{
		"gitRefs": []string{"refs/heads/ticket/qits-4211"},
	})
	if status != http.StatusOK {
		t.Fatalf("replace git-refs on reclaimed token: status %d, body %v", status, updated)
	}
	refs := stringList(updated["gitRefs"])
	if len(refs) != 1 || refs[0] != "refs/heads/ticket/qits-4211" {
		t.Fatalf("gitRefs = %v, want [refs/heads/ticket/qits-4211]", refs)
	}
}
