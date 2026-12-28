//go:build e2e

// Package e2e_test runs the scenarios against the built binary.
package e2e_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cucumber/godog"
)

type scenario struct {
	api, metrics string
	status       int
	body         string
}

func fetch(ctx context.Context, verb, url string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, verb, url, strings.NewReader("{}"))
	if err != nil {
		return 0, "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }() // reading is what can fail
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func (s *scenario) send(ctx context.Context, verb, path string) (err error) {
	s.status, s.body, err = fetch(ctx, verb, s.api+path)
	return err
}

func (s *scenario) statusIs(want int) error {
	if s.status != want {
		return fmt.Errorf("status = %d, want %d (body %q)", s.status, want, s.body)
	}
	return nil
}

func (s *scenario) mentions(want string) error {
	if !strings.Contains(s.body, want) {
		return fmt.Errorf("body = %q, want it to mention %q", s.body, want)
	}
	return nil
}

func (s *scenario) metricsMention(ctx context.Context, want string) error {
	_, body, err := fetch(ctx, http.MethodGet, s.metrics)
	if err != nil {
		return err
	}
	want = strings.ReplaceAll(want, `\"`, `"`)
	if !strings.Contains(body, want) {
		return fmt.Errorf("metrics do not mention %q", want)
	}
	return nil
}

// freeAddress returns a local address that was free a moment ago.
func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

// start builds and runs the service, and stops it when the test ends.
func start(t *testing.T, env ...string) (api, metrics string) {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "approvals")
	if out, err := exec.Command("go", "build", "-o", binary, "../cmd/approvals").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	httpAddr, grpcAddr, promAddr := freeAddress(t), freeAddress(t), freeAddress(t)
	service := exec.Command(binary)
	service.Env = append(os.Environ(),
		"APPROVALS_HTTP_PORT="+httpAddr, "APPROVALS_GRPC_PORT="+grpcAddr, "APPROVALS_PROM_PORT="+promAddr)
	service.Env = append(service.Env, env...)
	service.Stdout, service.Stderr = os.Stdout, os.Stderr
	if err := service.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = service.Process.Kill()
		_ = service.Wait()
	})
	for _, address := range []string{httpAddr, grpcAddr, promAddr} {
		deadline := time.Now().Add(10 * time.Second)
		for {
			conn, err := net.Dial("tcp", address)
			if err == nil {
				_ = conn.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("service not listening on %s: %v", address, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	return "http://" + httpAddr, "http://" + promAddr
}

func TestFeatures(t *testing.T) {
	clerk := fakeIssuer(t)
	api, metrics := start(t, "APPROVALS_AUTH_ISSUER="+clerk.url, "APPROVALS_POLICY_FILE=../examples/policies.json",
		"APPROVALS_DATA_DIR="+t.TempDir())
	suite := godog.TestSuite{
		ScenarioInitializer: func(sc *godog.ScenarioContext) {
			s := &scenario{}
			sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
				*s = scenario{api: api, metrics: metrics}
				return ctx, nil
			})
			approvalSteps(sc, &flow{api: api, clerk: clerk})
			sc.When(`^a client sends (GET|POST) "([^"]*)"$`, s.send)
			sc.Then(`^the response status is (\d+)$`, s.statusIs)
			sc.Then(`^the response mentions "([^"]*)"$`, s.mentions)
			sc.Then(`^the metrics mention "(.*)"$`, s.metricsMention)
		},
		Options: &godog.Options{Format: "pretty", Paths: []string{"features"}, Strict: true, TestingT: t},
	}
	if suite.Run() != 0 {
		t.Fatal("feature tests failed")
	}
}
