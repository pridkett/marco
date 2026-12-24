package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/pridkett/marco/internal/auth"
	"github.com/pridkett/marco/internal/config"
	"github.com/pridkett/marco/internal/localdns"
	"github.com/pridkett/marco/internal/runtime"
	"github.com/pridkett/marco/internal/store"
)

type dnsRecordsInput struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	After int    `json:"after"`
	Limit int    `json:"limit"`
}

type dnsRecordsData struct {
	Revision uint64          `json:"revision"`
	Records  []config.Record `json:"records"`
	Next     int             `json:"next,omitempty"`
}

func (s *server) managementDNSRecords(_ context.Context, _ auth.AccessToken, in dnsRecordsInput) (dnsRecordsData, *managementError) {
	if s.hooks.Snapshot == nil {
		return dnsRecordsData{}, unavailable("DNS records are unavailable.")
	}
	limit, problem := s.managementPageSize(in.Limit)
	if problem != nil {
		return dnsRecordsData{}, problem
	}
	if in.After < 0 || len(in.Name) > 254 {
		return dnsRecordsData{}, badInput("Check the DNS name filter and cursor.")
	}
	name := strings.ToLower(strings.TrimSpace(in.Name))
	typ := strings.ToUpper(strings.TrimSpace(in.Type))
	switch typ {
	case "", "A", "AAAA", "CNAME", "PTR":
	default:
		return dnsRecordsData{}, badInput("Choose A, AAAA, CNAME or PTR.")
	}
	state := s.hooks.Snapshot()
	result := dnsRecordsData{Revision: state.Revision, Records: []config.Record{}}
	for i := in.After; i < len(state.Desired.Records); i++ {
		record, err := localdns.NormalizeRecord(state.Desired.Records[i])
		if err != nil {
			slog.Warn("could not read manual DNS record", "error", err)
			return dnsRecordsData{}, unavailable("DNS records are unavailable.")
		}
		if typ != "" && record.Type != typ || !strings.Contains(record.Name, name) {
			continue
		}
		if len(result.Records) == limit {
			result.Next = i
			break
		}
		result.Records = append(result.Records, record)
	}
	return result, nil
}

type dnsRecordDelete struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// Only omission selects the whole set. Reject explicit null and empty values.
	Value json.RawMessage `json:"value"`
}

type dnsRecordsPatch struct {
	Revision uint64            `json:"revision"`
	Upsert   []config.Record   `json:"upsert"`
	Delete   []dnsRecordDelete `json:"delete"`
}

func (s *server) managementPatchDNSRecords(ctx context.Context, actor auth.AccessToken, patch dnsRecordsPatch) (dnsRecordsData, *managementError) {
	if patch.Revision == 0 {
		return dnsRecordsData{}, badInput("Provide the current DNS records revision.")
	}
	if len(patch.Upsert)+len(patch.Delete) == 0 {
		return dnsRecordsData{}, badInput("Provide at least one DNS record change.")
	}
	if len(patch.Upsert) > 1000 || len(patch.Delete) > 1000 {
		return dnsRecordsData{}, badInput("Provide at most 1000 upserts and 1000 deletes per request.")
	}
	if s.hooks.Update == nil {
		return dnsRecordsData{}, unavailable("DNS records are read-only.")
	}
	var result dnsRecordsData
	rev, problem := s.managementUpdateDNS(ctx, actor, "api-edit-dns-records", "DNS records", patch.Revision, func(state *config.State) error {
		records, affected, err := patch.apply(state.Desired.Records)
		if err != nil {
			return err
		}
		state.Desired.Records = records
		result.Records = affected
		return nil
	})
	if problem != nil {
		return dnsRecordsData{}, problem
	}
	result.Revision = rev
	return result, nil
}

// managementUpdateDNS applies a local DNS edit and reports failures in terms of
// the settings being edited.
func (s *server) managementUpdateDNS(ctx context.Context, actor auth.AccessToken, operation, settings string, revision uint64,
	change func(*config.State) error) (uint64, *managementError) {
	rev, err := s.managementUpdate(ctx, actor, operation, revision, change)
	var invalid *runtime.CompileError
	var recordErr *localdns.RecordError
	switch {
	case err == nil:
		return rev, nil
	case errors.Is(err, store.ErrStale):
		return 0, &managementError{http.StatusConflict, fmt.Sprintf("Revision %d is active. Reload the %s before retrying.", rev, settings)}
	case errors.As(err, &recordErr):
		return 0, &managementError{http.StatusUnprocessableEntity, recordErr.Error()}
	case errors.As(err, &invalid):
		slog.Warn("management DNS validation failed", "revision", rev, "error", err)
		return 0, &managementError{http.StatusUnprocessableEntity, fmt.Sprintf("The %s could not be compiled. Check the server log.", settings)}
	default:
		slog.Warn("management DNS update failed", "revision", rev, "error", err)
		return 0, unavailable("The DNS update could not be saved. Try again.")
	}
}

type recordKey struct{ name, typ, value string }

func (d dnsRecordDelete) key() (recordKey, error) {
	name, err := config.Name(d.Name)
	if err != nil {
		return recordKey{}, &localdns.RecordError{Message: fmt.Sprintf("Invalid DNS record name %.80q.", d.Name)}
	}
	typ := strings.ToUpper(strings.TrimSpace(d.Type))
	switch typ {
	case "A", "AAAA", "CNAME", "PTR":
	default:
		return recordKey{}, &localdns.RecordError{Message: fmt.Sprintf("Use A, AAAA, CNAME or PTR for %s", name)}
	}
	if d.Value == nil {
		return recordKey{name, typ, ""}, nil
	}
	var value string
	if json.Unmarshal(d.Value, &value) != nil || value == "" {
		return recordKey{}, &localdns.RecordError{Message: fmt.Sprintf("Provide a nonempty %s value for %s", typ, name)}
	}
	record, err := localdns.NormalizeRecord(config.Record{Name: name, Type: typ, Value: value})
	return recordKey{name, typ, record.Value}, err
}

func upsertKey(r config.Record) recordKey {
	if r.Type == "CNAME" {
		return recordKey{r.Name, r.Type, ""}
	}
	return recordKey{r.Name, r.Type, r.Value}
}

// Match deletes against the original records. Merge upserts in place, including
// records deleted and re-added in one request, so retries preserve list order.
func (p dnsRecordsPatch) apply(current []config.Record) ([]config.Record, []config.Record, error) {
	touched := make(map[string]bool)
	deletes := make(map[recordKey]bool)
	for _, d := range p.Delete {
		key, err := d.key()
		if err != nil {
			return nil, nil, err
		}
		deletes[key] = false
		touched[key.name] = true
	}
	upserts := make(map[recordKey]config.Record)
	matched := make(map[recordKey]bool)
	var order []recordKey
	for _, spec := range p.Upsert {
		r, err := localdns.NormalizeRecord(spec)
		if err != nil {
			return nil, nil, err
		}
		key := upsertKey(r)
		if prior, ok := upserts[key]; ok {
			if prior != r {
				return nil, nil, &localdns.RecordError{Message: fmt.Sprintf("Conflicting %s upserts for %s", r.Type, r.Name)}
			}
			continue
		}
		upserts[key] = r
		order = append(order, key)
		touched[r.Name] = true
	}

	var records []config.Record
	affected := []config.Record{}
	for _, spec := range current {
		r, err := localdns.NormalizeRecord(spec)
		if err != nil {
			return nil, nil, err
		}
		if !touched[r.Name] {
			records = append(records, spec)
			continue
		}
		remove := false
		for _, key := range []recordKey{{r.Name, r.Type, ""}, {r.Name, r.Type, r.Value}} {
			if _, ok := deletes[key]; ok {
				deletes[key] = true
				remove = true
			}
		}
		key := upsertKey(r)
		if replacement, ok := upserts[key]; ok {
			if replacement != r {
				spec, r = replacement, replacement
			}
			matched[key] = true
		} else if remove {
			continue
		}
		records = append(records, spec)
		affected = append(affected, r)
	}
	for key, found := range deletes {
		if !found {
			description := strings.TrimSpace(key.typ + " " + key.value)
			return nil, nil, &localdns.RecordError{Message: fmt.Sprintf("No matching %s record at %s", description, key.name)}
		}
	}
	for _, key := range order {
		if !matched[key] {
			records = append(records, upserts[key])
			affected = append(affected, upserts[key])
		}
	}
	return records, affected, nil
}
