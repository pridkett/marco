package admin

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/pridkett/marco/internal/auth"
	"github.com/pridkett/marco/internal/config"
	"github.com/pridkett/marco/internal/localdns"
)

// dnsSuppression omits an absent name or address, which config.Suppression
// writes as an empty string.
type dnsSuppression struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
}

func (d dnsSuppression) normalize() (config.Suppression, error) {
	rule := config.Suppression{Name: strings.TrimSpace(d.Name)}
	if address := strings.TrimSpace(d.Address); address != "" {
		ip, err := netip.ParseAddr(address)
		if err != nil {
			return rule, &localdns.RecordError{Message: fmt.Sprintf("Invalid suppression address %.80q.", d.Address)}
		}
		rule.Address = ip
	}
	return localdns.NormalizeSuppression(rule)
}

func describeSuppression(rule config.Suppression) dnsSuppression {
	out := dnsSuppression{Name: rule.Name}
	if rule.Address.IsValid() {
		out.Address = rule.Address.String()
	}
	return out
}

type dnsSuppressionsInput struct {
	After int `json:"after"`
	Limit int `json:"limit"`
}

type dnsSuppressionsData struct {
	Revision     uint64           `json:"revision"`
	Suppressions []dnsSuppression `json:"suppressions"`
	Next         int              `json:"next,omitempty"`
}

func (s *server) managementDNSSuppressions(_ context.Context, _ auth.AccessToken, in dnsSuppressionsInput) (dnsSuppressionsData, *managementError) {
	if s.hooks.Snapshot == nil {
		return dnsSuppressionsData{}, unavailable("DNS suppressions are unavailable.")
	}
	limit, problem := s.managementPageSize(in.Limit)
	if problem != nil {
		return dnsSuppressionsData{}, problem
	}
	if in.After < 0 {
		return dnsSuppressionsData{}, badInput("Check the suppression cursor.")
	}
	state := s.hooks.Snapshot()
	result := dnsSuppressionsData{Revision: state.Revision, Suppressions: []dnsSuppression{}}
	for i := in.After; i < len(state.Desired.Suppressions); i++ {
		if len(result.Suppressions) == limit {
			result.Next = i
			break
		}
		rule, err := localdns.NormalizeSuppression(state.Desired.Suppressions[i])
		if err != nil {
			slog.Warn("could not read DNS suppression", "error", err)
			return dnsSuppressionsData{}, unavailable("DNS suppressions are unavailable.")
		}
		result.Suppressions = append(result.Suppressions, describeSuppression(rule))
	}
	return result, nil
}

type dnsSuppressionsPatch struct {
	Revision uint64           `json:"revision"`
	Add      []dnsSuppression `json:"add"`
	Delete   []dnsSuppression `json:"delete"`
}

func (s *server) managementPatchDNSSuppressions(ctx context.Context, actor auth.AccessToken, patch dnsSuppressionsPatch) (revisionData, *managementError) {
	if patch.Revision == 0 {
		return revisionData{}, badInput("Provide the current DNS suppressions revision.")
	}
	if len(patch.Add)+len(patch.Delete) == 0 {
		return revisionData{}, badInput("Provide at least one DNS suppression change.")
	}
	if len(patch.Add) > 1000 || len(patch.Delete) > 1000 {
		return revisionData{}, badInput("Provide at most 1000 additions and 1000 deletes per request.")
	}
	if s.hooks.Update == nil {
		return revisionData{}, unavailable("DNS suppressions are read-only.")
	}
	rev, problem := s.managementUpdateDNS(ctx, actor, "api-edit-dns-suppressions", "DNS suppressions", patch.Revision, func(state *config.State) error {
		rules, err := patch.apply(state.Desired.Suppressions)
		if err != nil {
			return err
		}
		state.Desired.Suppressions = rules
		return nil
	})
	if problem != nil {
		return revisionData{}, problem
	}
	return revisionData{Revision: rev}, nil
}

// apply matches deletes against the original rules. A rule that is also added
// stays in place, so repeating an addition keeps the list unchanged.
func (p dnsSuppressionsPatch) apply(current []config.Suppression) ([]config.Suppression, error) {
	deletes := make(map[config.Suppression]bool)
	for _, d := range p.Delete {
		rule, err := d.normalize()
		if err != nil {
			return nil, err
		}
		deletes[rule] = false
	}
	present := make(map[config.Suppression]bool)
	var order []config.Suppression
	for _, a := range p.Add {
		rule, err := a.normalize()
		if err != nil {
			return nil, err
		}
		if _, ok := present[rule]; !ok {
			present[rule] = false
			order = append(order, rule)
		}
	}
	var rules []config.Suppression
	for _, spec := range current {
		rule, err := localdns.NormalizeSuppression(spec)
		if err != nil {
			return nil, err
		}
		_, remove := deletes[rule]
		if remove {
			deletes[rule] = true
		}
		if _, ok := present[rule]; ok {
			present[rule] = true
		} else if remove {
			continue
		}
		rules = append(rules, spec)
	}
	for rule, found := range deletes {
		if !found {
			d := describeSuppression(rule)
			return nil, &localdns.RecordError{Message: fmt.Sprintf("No matching suppression for %s", strings.TrimSpace(d.Name+" "+d.Address))}
		}
	}
	for _, rule := range order {
		if !present[rule] {
			rules = append(rules, rule)
		}
	}
	return rules, nil
}
