package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/0xste/approvals-api/internal/policy"
)

// Policy says which requests it covers and who has to approve them.
type Policy struct {
	Name string `json:"name"`
	// Resource is a resource name, or a prefix ending in *.
	Resource string   `json:"resource"`
	Actions  []string `json:"actions"`
	policy.Policy
}

func (p Policy) covers(resource string, actions []string) bool {
	if prefix, ok := strings.CutSuffix(p.Resource, "*"); ok {
		if !strings.HasPrefix(resource, prefix) {
			return false
		}
	} else if resource != p.Resource {
		return false
	}
	return !slices.ContainsFunc(actions, func(a string) bool { return !slices.Contains(p.Actions, a) })
}

// LoadPolicies reads {"policies": [...]} from path. The first policy that covers a request applies, and
// a request that none covers is refused.
func LoadPolicies(path string) ([]Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy file: %w", err)
	}
	var file struct {
		Policies []Policy `json:"policies"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields() // a misspelt field must not silently loosen a policy
	if err := d.Decode(&file); err != nil {
		return nil, fmt.Errorf("policy file: %w", err)
	}
	if len(file.Policies) == 0 {
		return nil, errors.New("policy file has no policies")
	}
	for _, p := range file.Policies {
		if p.Name == "" || p.Version == "" || p.Resource == "" || len(p.Actions) == 0 {
			return nil, fmt.Errorf("policy %q needs a name, version, resource and actions", p.Name)
		}
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("policy %q: %w", p.Name, err)
		}
	}
	return file.Policies, nil
}
