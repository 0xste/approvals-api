// Package policy decides whether a request has the approvals it needs.
package policy

import (
	"errors"
	"fmt"
	"slices"
)

// Rule requires at least Min approvers holding Role.
type Rule struct {
	Role string
	Min  int
}

// Policy is a list of rules that must all be satisfied by different people.
type Policy struct {
	Version string
	Rules   []Rule
}

// Decision is one person's answer, with the roles they held when they gave it.
type Decision struct {
	Approver string
	Approve  bool
	Roles    []string
}

// Outcome is the state a set of decisions leads to.
type Outcome int

// The possible outcomes.
const (
	Pending Outcome = iota
	Approved
	Rejected
)

// maxApprovers bounds the work a policy can ask for.
const maxApprovers = 100

// Validate reports whether the policy can ever be satisfied as intended.
func (p Policy) Validate() error {
	if len(p.Rules) == 0 {
		return errors.New("policy has no rules")
	}
	total := 0
	for i, r := range p.Rules {
		if r.Role == "" {
			return fmt.Errorf("rule %d has no role", i)
		}
		if r.Min < 1 || r.Min > maxApprovers {
			return fmt.Errorf("rule %d needs between 1 and %d approvers, not %d", i, maxApprovers, r.Min)
		}
		total += r.Min
	}
	if total > maxApprovers {
		return fmt.Errorf("policy needs more than %d approvers", maxApprovers)
	}
	return nil
}

// Eligible reports whether a person with these roles may decide on requester's request.
func (p Policy) Eligible(requester, approver string, roles []string) bool {
	return approver != "" && approver != requester &&
		slices.ContainsFunc(p.Rules, func(r Rule) bool { return slices.Contains(roles, r.Role) })
}

// Evaluate applies decisions to the policy. Ineligible decisions are ignored, any eligible rejection
// rejects, and each approver fills at most one place. An invalid policy approves nothing.
func (p Policy) Evaluate(requester string, decisions []Decision) Outcome {
	var approvers []Decision
	seen := map[string]bool{}
	for _, d := range decisions {
		if !p.Eligible(requester, d.Approver, d.Roles) {
			continue
		}
		if !d.Approve {
			return Rejected
		}
		if !seen[d.Approver] {
			seen[d.Approver] = true
			approvers = append(approvers, d)
		}
	}
	if p.Validate() != nil || !p.filled(approvers) {
		return Pending
	}
	return Approved
}

// filled reports whether every place in the policy can be given to a different approver. Someone with
// several roles may need to move to another place to make room, so this is bipartite matching.
func (p Policy) filled(approvers []Decision) bool {
	var places []string
	for _, r := range p.Rules {
		for range r.Min {
			places = append(places, r.Role)
		}
	}
	holder := make([]int, len(places)) // approver index + 1, or 0 when empty
	var assign func(approver int, tried []bool) bool
	assign = func(approver int, tried []bool) bool {
		for i, role := range places {
			if tried[i] || !slices.Contains(approvers[approver].Roles, role) {
				continue
			}
			tried[i] = true
			if holder[i] == 0 || assign(holder[i]-1, tried) {
				holder[i] = approver + 1
				return true
			}
		}
		return false
	}
	matched := 0
	for a := range approvers {
		if assign(a, make([]bool, len(places))) {
			matched++
		}
	}
	return matched == len(places)
}
