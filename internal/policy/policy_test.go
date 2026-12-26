package policy

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/cucumber/godog"
)

type scenario struct {
	policy    Policy
	requester string
	decisions []Decision
}

func (s *scenario) aPolicy(first int, firstRole string, second int, secondRole string) {
	s.policy = Policy{Version: "1", Rules: []Rule{{firstRole, first}, {secondRole, second}}}
}

func (s *scenario) asks(requester string) { s.requester = requester }

func (s *scenario) decides(approver, roles, verb string) {
	s.decisions = append(s.decisions, Decision{Approver: approver, Approve: verb == "approves", Roles: strings.Split(roles, ",")})
}

func (s *scenario) outcomeIs(want string) error {
	names := map[Outcome]string{Pending: "pending", Approved: "approved", Rejected: "rejected"}
	if got := names[s.policy.Evaluate(s.requester, s.decisions)]; got != want {
		return fmt.Errorf("outcome = %s, want %s", got, want)
	}
	return nil
}

func TestFeatures(t *testing.T) {
	suite := godog.TestSuite{
		ScenarioInitializer: func(sc *godog.ScenarioContext) {
			s := &scenario{}
			sc.Before(func(ctx context.Context, _ *godog.Scenario) (context.Context, error) {
				*s = scenario{}
				return ctx, nil
			})
			sc.Given(`^a policy needing (\d+) "([^"]*)" and (\d+) "([^"]*)"$`, s.aPolicy)
			sc.Given(`^"([^"]*)" asks for approval$`, s.asks)
			sc.When(`^"([^"]*)" with roles "([^"]*)" (approves|rejects)$`, s.decides)
			sc.Then(`^the request is (pending|approved|rejected)$`, s.outcomeIs)
		},
		Options: &godog.Options{Format: "progress", Paths: []string{"features"}, Strict: true, TestingT: t},
	}
	if suite.Run() != 0 {
		t.Fatal("feature tests failed")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		rules   []Rule
		wantErr bool
	}{
		{name: "one rule", rules: []Rule{{"security", 1}}},
		{name: "no rules", wantErr: true},
		{name: "no role", rules: []Rule{{"", 1}}, wantErr: true},
		{name: "nobody needed", rules: []Rule{{"security", 0}}, wantErr: true},
		{name: "too many in total", rules: []Rule{{"a", 60}, {"b", 60}}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Policy{Rules: tt.rules}.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate(%v) = %v, want error %t", tt.rules, err, tt.wantErr)
			}
			if tt.wantErr && (Policy{Rules: tt.rules}).Evaluate("sam", nil) == Approved {
				t.Errorf("Evaluate with invalid rules %v approved", tt.rules)
			}
		})
	}
}
