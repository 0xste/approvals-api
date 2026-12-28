//go:build e2e

package e2e_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cucumber/godog"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/0xste/approvals-api/internal/attest"
)

// issuer stands in for Clerk: it publishes a key set and signs tokens with it.
type issuer struct {
	url string
	key *rsa.PrivateKey
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func fakeIssuer(t *testing.T) issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(server.Close)
	return issuer{url: server.URL, key: key}
}

func (i issuer) token(subject, roles string, expires time.Time) (string, error) {
	claims := map[string]any{"iss": i.url, "sub": subject, "exp": expires.Unix()}
	if roles != "" {
		claims["roles"] = strings.Split(roles, ",")
	}
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "k", "typ": "JWT"})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signed := b64(header) + "." + b64(body)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	return signed + "." + b64(sig), err
}

type flow struct {
	api    string
	clerk  issuer
	status int
	body   []byte
	id     string
}

// call makes a request as subject, or with no token when subject is empty.
func (f *flow) call(ctx context.Context, subject, roles, verb, path string, body any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, verb, f.api+path, strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	if subject != "" {
		token, err := f.clerk.token(subject, roles, time.Now().Add(time.Minute))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }() // reading is what can fail
	f.status = resp.StatusCode
	f.body, err = io.ReadAll(resp.Body)
	return err
}

// read decodes the response of a call that must have succeeded.
func (f *flow) read(into any) error {
	if f.status != http.StatusOK {
		return fmt.Errorf("status = %d (%s), want 200", f.status, f.body)
	}
	return json.Unmarshal(f.body, into)
}

func (f *flow) ask(ctx context.Context, subject, action, resource, audience, lifetime string) error {
	body := map[string]any{"resource": resource, "actions": []string{action}, "audience": audience}
	if lifetime != "" {
		body["lifetime"] = lifetime
	}
	if err := f.call(ctx, subject, "", http.MethodPost, "/v1/approvals", body); err != nil {
		return err
	}
	var res struct {
		Approval struct{ ApprovalID string } `json:"approval"`
	}
	if f.status == http.StatusOK {
		if err := f.read(&res); err != nil {
			return err
		}
		f.id = res.Approval.ApprovalID
	}
	return nil
}

func (f *flow) decide(ctx context.Context, subject, roles, verb string) error {
	return f.call(ctx, subject, roles, http.MethodPost, "/v1/approvals/"+f.id+":decide", map[string]any{"approve": verb == "approves"})
}

func (f *flow) revoke(ctx context.Context, subject, roles string) error {
	return f.call(ctx, subject, roles, http.MethodPost, "/v1/approvals/"+f.id+":revoke", map[string]any{})
}

func (f *flow) statusIs(ctx context.Context, want string) error {
	if err := f.call(ctx, "mch_bot", "", http.MethodGet, "/v1/approvals/"+f.id, nil); err != nil {
		return err
	}
	var res struct {
		Approval struct{ Status string } `json:"approval"`
	}
	if err := f.read(&res); err != nil {
		return err
	}
	if res.Approval.Status != want {
		return fmt.Errorf("status = %s, want %s", res.Approval.Status, want)
	}
	return nil
}

func (f *flow) responseIs(want int) error {
	if f.status != want {
		return fmt.Errorf("status = %d (%s), want %d", f.status, f.body, want)
	}
	return nil
}

type attestation struct {
	Approval  attest.Envelope   `json:"approval"`
	Decisions []attest.Envelope `json:"decisions"`
	Log       struct {
		Index      int64    `json:"index,string"`
		TreeSize   int64    `json:"treeSize,string"`
		Hashes     [][]byte `json:"hashes"`
		Checkpoint string   `json:"checkpoint"`
		Entry      []byte   `json:"entry"`
	} `json:"log"`
}

func (f *flow) attestation(ctx context.Context) (attestation, error) {
	var a attestation
	if err := f.call(ctx, "mch_bot", "", http.MethodGet, "/v1/approvals/"+f.id+"/attestation", nil); err != nil {
		return a, err
	}
	return a, f.read(&a)
}

func (f *flow) verify(ctx context.Context, audience, action, resource, presenter, want string) error {
	a, err := f.attestation(ctx)
	if err != nil {
		return err
	}
	if err := f.call(ctx, audience, "", http.MethodPost, "/v1/approvals:verify", map[string]any{
		"approval": a.Approval, "presenter": presenter, "resource": resource, "action": action,
	}); err != nil {
		return err
	}
	var res struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason"`
	}
	if err := f.read(&res); err != nil {
		return err
	}
	if res.Valid != (want == "valid") {
		return fmt.Errorf("valid = %t (%s), want %s", res.Valid, res.Reason, want)
	}
	return nil
}

// verifyOffline checks an attestation the way a client would, using only published keys.
func (f *flow) verifyOffline(ctx context.Context) error {
	a, err := f.attestation(ctx)
	if err != nil {
		return err
	}
	if err := f.call(ctx, "", "", http.MethodGet, "/v1/keys", nil); err != nil {
		return err
	}
	var published struct {
		Keys []struct{ Kid, Alg, X, Pub string } `json:"keys"`
	}
	if err := f.read(&published); err != nil {
		return err
	}
	var keys []attest.PublicKey
	for _, k := range published.Keys {
		algorithm, encoded := k.Alg, k.Pub
		if k.Alg == "EdDSA" {
			algorithm, encoded = attest.Ed25519, k.X
		}
		raw, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			return err
		}
		keys = append(keys, attest.PublicKey{ID: k.Kid, Algorithm: algorithm, Bytes: raw})
	}
	if _, err := attest.Check(a.Approval, a.Decisions, keys, attest.Use{
		Presenter: "mch_bot", Audience: "mch_deployer", Resource: "db/prod/orders", Action: "restore", At: time.Now(),
	}); err != nil {
		return fmt.Errorf("offline check: %w", err)
	}
	lines := strings.Split(a.Log.Checkpoint, "\n")
	if len(lines) < 3 || lines[1] != strconv.FormatInt(a.Log.TreeSize, 10) {
		return errors.New("checkpoint does not match the proof")
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil {
		return err
	}
	proof := make(tlog.RecordProof, len(a.Log.Hashes))
	for i, h := range a.Log.Hashes {
		proof[i] = tlog.Hash(h)
	}
	if !strings.Contains(string(a.Log.Entry), attest.Digest(a.Approval)) {
		return errors.New("log entry is not about this approval")
	}
	return tlog.CheckRecord(proof, a.Log.TreeSize, tlog.Hash(root), a.Log.Index, tlog.RecordHash(a.Log.Entry))
}

func approvalSteps(sc *godog.ScenarioContext, f *flow) {
	sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
		f.status, f.body, f.id = 0, nil, ""
		return ctx, nil
	})
	sc.When(`^"([^"]*)" asks to "([^"]*)" "([^"]*)" for "([^"]*)"()$`, f.ask)
	sc.When(`^"([^"]*)" asks to "([^"]*)" "([^"]*)" for "([^"]*)" lasting "([^"]*)"$`, f.ask)
	sc.When(`^"([^"]*)" with roles "([^"]*)" (approves|rejects)$`, f.decide)
	sc.When(`^"([^"]*)" with roles "([^"]*)" revokes it$`, f.revoke)
	sc.Then(`^the approval is "([^"]*)"$`, f.statusIs)
	sc.Then(`^the call is answered (\d+)$`, f.responseIs)
	sc.Then(`^"([^"]*)" finds "([^"]*)" on "([^"]*)" by "([^"]*)" (valid|invalid)$`, f.verify)
	sc.Then(`^the attestation checks out offline$`, f.verifyOffline)
	sc.When(`^"([^"]*)" reads it$`, func(ctx context.Context, subject string) error {
		return f.call(ctx, subject, "", http.MethodGet, "/v1/approvals/"+f.id, nil)
	})
	sc.When(`^someone sends a 2 MB request without a token$`, func(ctx context.Context) error {
		return f.call(ctx, "", "", http.MethodPost, "/v1/approvals", map[string]any{"justification": strings.Repeat("x", 2<<20)})
	})
	sc.When(`^someone without a token lists approvals$`, func(ctx context.Context) error {
		return f.call(ctx, "", "", http.MethodGet, "/v1/approvals", nil)
	})
}
