package admin

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/pridkett/marco/internal/auth"
	"github.com/pridkett/marco/internal/config"
	"github.com/pridkett/marco/internal/contract"
	"github.com/pridkett/marco/internal/localdns"
	"github.com/pridkett/marco/internal/policy"
	"github.com/pridkett/marco/internal/runtime"
	"github.com/pridkett/marco/internal/store"
)

func TestManagementDNSSuppressions(t *testing.T) {
	const origin = "https://marco.test"
	const path = managementPrefix + "/dns/suppressions"
	issuer, mint := managementIssuer(t)
	token := func(scopes string) string {
		return mint("at+jwt", origin+mcpPath, scopes, time.Now().Add(time.Hour))
	}
	read := token(managementRead)
	writer := token(managementRead + " " + managementDNSWrite)

	desired := config.Defaults()
	desired.Zones = []config.Zone{{Name: "example.test.", Private: true, Publish: true}}
	desired.Records = []config.Record{{Name: "manual.example.test.", Type: "A", Value: "192.0.2.10"}}
	desired.Suppressions = []config.Suppression{{Name: "Hidden", Address: netip.MustParseAddr("192.0.2.99")}}
	ctx := t.Context()
	db, err := store.Open(ctx, t.TempDir(), desired)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	manager, err := auth.New(ctx, db, auth.Settings{PublicURL: origin, Issuer: issuer, ClientID: "console", ClientSecret: "test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := runtime.Open(ctx, db, func(state *config.State, _ *contract.View) (*contract.View, error) {
		local, err := localdns.Compile(state)
		if err != nil {
			return nil, err
		}
		rules, err := policy.Compile(state, nil)
		return &contract.View{Local: local, Policies: rules}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	rev, err := p.Update(ctx, 0, func(state *config.State) error {
		state.Devices = map[string]config.Device{"cam": {ID: "cam", Canonical: "cam", Controller: "unifi", Connected: true,
			Addresses: []config.Address{
				{IP: netip.MustParseAddr("192.0.2.10"), Active: true, Publish: true},
				{IP: netip.MustParseAddr("192.0.2.11"), Active: true, Publish: true},
			}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := New(manager, nil, Hooks{ManagementAPI: true, Snapshot: p.Snapshot, Update: p.Update, Revision: p.Revision, ManagementMaxPageSize: 2})
	list := func(query string) dnsSuppressionsData {
		t.Helper()
		w := managementRequest(t, handler, "GET", path+query, read, "", 200)
		var data dnsSuppressionsData
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil || data.Suppressions == nil {
			t.Fatalf("invalid suppressions response %s (%v)", w.Body, err)
		}
		return data
	}
	patch := func(changes string, status int, want string) {
		t.Helper()
		before := p.Snapshot()
		w := managementRequest(t, handler, "PATCH", path, writer, fmt.Sprintf(`{"revision":%d,%s}`, rev, changes), status)
		if !strings.Contains(w.Body.String(), want) {
			t.Fatalf("expected %q, got %s", want, w.Body)
		}
		if status != 200 && !reflect.DeepEqual(p.Snapshot(), before) {
			t.Fatalf("failed change modified state: %s", changes)
		}
		rev = p.Revision()
	}
	answers := func(want ...string) {
		t.Helper()
		var got []string
		for _, rr := range p.View().Local.Lookup("cam.example.test.", dns.TypeA).Answer {
			got = append(got, rr.(*dns.A).A.String())
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cam answers = %v, want %v", got, want)
		}
	}

	for _, scopes := range []string{managementRead, managementRead + " " + managementPolicyWrite, managementDNSWrite} {
		w := managementRequest(t, handler, "PATCH", path, token(scopes), "{}", 403)
		if challenge := w.Header().Get("WWW-Authenticate"); !strings.Contains(challenge, `scope="`+managementRead+" "+managementDNSWrite+`"`) {
			t.Fatalf("unexpected challenge %s", challenge)
		}
	}
	managementRequest(t, handler, "GET", path, token(managementDNSWrite), "", 403)
	hidden := dnsSuppression{Name: "hidden.", Address: "192.0.2.99"}
	if got := list(""); got.Revision != rev || !reflect.DeepEqual(got.Suppressions, []dnsSuppression{hidden}) {
		t.Fatalf("initial suppressions: %+v", got)
	}
	answers("192.0.2.10", "192.0.2.11")

	// A pair hides one address. Repeating it, or writing it another way, is a no-op.
	patch(`"add":[{"name":"CAM","address":"192.0.2.10"}]`, 200, `"revision":`+fmt.Sprint(rev+1))
	answers("192.0.2.11")
	added := rev
	patch(`"add":[{"name":"cam.","address":"::ffff:192.0.2.10"},{"name":"cam","address":"192.0.2.10"}]`, 200, "")
	if rev != added {
		t.Fatal("repeated suppression created a revision")
	}
	var count int
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_audit
		WHERE account = ? AND operation = 'api-edit-dns-suppressions' AND result = 'success' AND revision = ?`, issuer+"|operator", rev).Scan(&count); err != nil || count == 0 {
		t.Fatalf("audit count = %d (%v)", count, err)
	}
	managementRequest(t, handler, "PATCH", path, writer, fmt.Sprintf(`{"revision":%d,"add":[{"name":"late"}]}`, rev-1), 409)

	const valid = `"add":[{"name":"other"}],`
	for _, tc := range []struct {
		change, message string
		status          int
	}{
		{`"add":[],"delete":[]`, "at least one", 400},
		{`"suppressions":[]`, "arguments", 400},
		{`"delete":` + jsonText(make([]dnsSuppression, 1001)), "1000", 400},
		{`"add":[{}]`, "a name, an address or both", 422},
		{`"add":[{"name":"bad name"}]`, "bad name", 422},
		{`"add":[{"address":"192.0.2.300"}]`, "192.0.2.300", 422},
		{`"add":[{"address":"fe80::1%eth0"}]`, "zone", 422},
		// Neither half of a pair matches the pair.
		{valid + `"delete":[{"name":"cam"}]`, "No matching suppression for cam.", 422},
		{valid + `"delete":[{"address":"192.0.2.10"}]`, "192.0.2.10", 422},
	} {
		patch(tc.change, tc.status, tc.message)
	}

	// One request can swap a pair for a rule covering every address of the name.
	patch(`"delete":[{"name":"cam","address":"192.0.2.10"}],"add":[{"name":"cam"},{"address":"2001:db8::1"}]`, 200, "")
	answers()
	if got := p.View().Local.Lookup("manual.example.test.", dns.TypeA); len(got.Answer) != 1 {
		t.Fatal("suppression hid a manual record")
	}
	page := list("?limit=2")
	if len(page.Suppressions) != 2 || page.Next == 0 {
		t.Fatalf("first page: %+v", page)
	}
	last := list(fmt.Sprintf("?limit=2&after=%d", page.Next))
	want := []dnsSuppression{hidden, {Name: "cam."}, {Address: "2001:db8::1"}}
	if got := append(page.Suppressions, last.Suppressions...); last.Next != 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("suppressions = %+v", got)
	}

	args := fmt.Sprintf(`{"revision":%d,"delete":[{"name":"cam"},{"address":"2001:db8::1"}]}`, rev)
	w := managementRequest(t, handler, "POST", mcpPath, writer,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"update_dns_suppressions","arguments":`+args+`}}`, 200)
	requireJSON(t, w, `"structuredContent":{"revision":`+fmt.Sprint(rev+1))
	answers("192.0.2.10", "192.0.2.11")
	if got := p.Snapshot().Desired; !reflect.DeepEqual(got, desired) {
		t.Fatalf("unrelated settings changed: %+v", got)
	}
}
