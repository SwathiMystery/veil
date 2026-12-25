package cloudflare

import (
	"strings"

	"github.com/SwathiMystery/veil/internal/model"
)

// Rule naming (section 7.2): veil:<alias_id> for a live rule,
// veil:<alias_id>:deleted for the drop rule that shields a soft deleted
// alias from a forwarding or worker catch-all.
const (
	RulePrefix     = "veil:"
	deletedSuffix  = ":deleted"
	WorkerName     = "veil-shim"
	ActionForward  = "forward"
	ActionDrop     = "drop"
	ActionWorker   = "worker"
	MatcherLiteral = "literal"
	MatcherAll     = "all"
)

// RuleName returns the rule name for an alias.
func RuleName(aliasID string) string { return RulePrefix + aliasID }

// DeletedRuleName returns the rule name for a soft deleted alias.
func DeletedRuleName(aliasID string) string { return RulePrefix + aliasID + deletedSuffix }

// ParseRuleName maps a rule name back to an alias id. ok is false for
// rules veil did not create.
func ParseRuleName(name string) (aliasID string, deleted, ok bool) {
	if !strings.HasPrefix(name, RulePrefix) {
		return "", false, false
	}
	rest := strings.TrimPrefix(name, RulePrefix)
	if strings.HasSuffix(rest, deletedSuffix) {
		rest = strings.TrimSuffix(rest, deletedSuffix)
		deleted = true
	}
	if rest == "" || strings.Contains(rest, ":") {
		return "", false, false
	}
	return rest, deleted, true
}

// ForwardRule builds the literal forward rule of an active alias.
func ForwardRule(aliasID, address, destination string) Rule {
	return Rule{
		Name:     RuleName(aliasID),
		Enabled:  true,
		Priority: 0,
		Matchers: []Matcher{{Type: MatcherLiteral, Field: "to", Value: address}},
		Actions:  []Action{{Type: ActionForward, Value: []string{destination}}},
	}
}

// DropRule builds the literal drop rule of a disabled alias (or, with
// deleted set, the shield rule of a soft deleted alias).
func DropRule(aliasID, address string, deleted bool) Rule {
	name := RuleName(aliasID)
	if deleted {
		name = DeletedRuleName(aliasID)
	}
	return Rule{
		Name:     name,
		Enabled:  true,
		Priority: 0,
		Matchers: []Matcher{{Type: MatcherLiteral, Field: "to", Value: address}},
		Actions:  []Action{{Type: ActionDrop}},
	}
}

// RuleFor builds the rule an alias should have given its status. Deleted
// aliases get the shield drop rule; disabled a drop rule; active a forward
// rule to destination.
func RuleFor(a *model.Alias, destination string) Rule {
	switch a.Status {
	case model.AliasDeleted:
		return DropRule(a.ID, a.Address, true)
	case model.AliasDisabled:
		return DropRule(a.ID, a.Address, false)
	default:
		return ForwardRule(a.ID, a.Address, destination)
	}
}

// CatchAllWorker is the catch-all of worker mode (section 7.3).
func CatchAllWorker() Rule {
	return Rule{
		Name:     "veil worker",
		Enabled:  true,
		Matchers: []Matcher{{Type: MatcherAll}},
		Actions:  []Action{{Type: ActionWorker, Value: []string{WorkerName}}},
	}
}

// CatchAllDisabled is the catch-all veil installs when a domain leaves
// worker mode: disabled, so unknown addresses are rejected by Cloudflare.
func CatchAllDisabled() Rule {
	return Rule{
		Name:     "veil catch-all off",
		Enabled:  false,
		Matchers: []Matcher{{Type: MatcherAll}},
		Actions:  []Action{{Type: ActionDrop}},
	}
}

// CatchAllShields reports whether mail to a deleted alias would reach
// somewhere if its rule were simply removed: a catch-all that is enabled
// and forwards or runs a worker. Disabled or drop catch-alls mean the
// address dies with its rule.
func CatchAllShields(ca *Rule) bool {
	if ca == nil || !ca.Enabled {
		return false
	}
	for _, act := range ca.Actions {
		if act.Type == ActionForward || act.Type == ActionWorker {
			return true
		}
	}
	return false
}

// IsWorkerCatchAll reports whether the catch-all runs the veil worker.
func IsWorkerCatchAll(ca *Rule) bool {
	if ca == nil || !ca.Enabled {
		return false
	}
	for _, act := range ca.Actions {
		if act.Type == ActionWorker {
			for _, v := range act.Value {
				if v == WorkerName {
					return true
				}
			}
		}
	}
	return false
}

// describeMatcher renders a rule's matcher for the reconcile report.
func describeMatcher(r Rule) string {
	for _, m := range r.Matchers {
		if m.Type == MatcherLiteral {
			return m.Value
		}
		if m.Type == MatcherAll {
			return "*"
		}
	}
	return ""
}

// describeActions renders a rule's actions for the reconcile report, for
// example ["forward:me@gmail.com"] or ["drop"].
func describeActions(r Rule) []string {
	out := make([]string, 0, len(r.Actions))
	for _, a := range r.Actions {
		if len(a.Value) == 0 {
			out = append(out, a.Type)
			continue
		}
		out = append(out, a.Type+":"+strings.Join(a.Value, ","))
	}
	return out
}
