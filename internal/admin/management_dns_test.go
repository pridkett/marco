package admin

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/pridkett/marco/internal/dnsserver"
	"github.com/pridkett/marco/internal/localdns"
	"github.com/pridkett/marco/internal/policy"
	"github.com/pridkett/marco/internal/runtime"
	"github.com/pridkett/marco/internal/store"
)

func TestManagementDNSRecords(t *testing.T) {
	for _, transport := range []string{"REST", "MCP"} {
		t.Run(transport, func(t *testing.T) { testDNSRecords(t, transport) })
	}
}

func testDNSRecords(t *testing.T, transport string) {
	const origin = "https://marco.test"
	const path = managementPrefix + "/dns/records"
	issuer, mint := managementIssuer(t)
	token := func(scopes string) string {
		return mint("at+jwt", origin+mcpPath, scopes, time.Now().Add(time.Hour))
	}
	read := token(managementRead)
	writer := token(managementRead + " " + managementDNSWrite)

	desired := config.Defaults()
	desired.Zones = []config.Zone{{Name: "example.test.", Private: true, Publish: true}}
	desired.Suppressions = []config.Suppression{{Name: "hidden.example.test."}}
	desired.StaticTTL, desired.DynamicTTL = 420, 90
	desired.Records = []config.Record{
		{Name: "Node.Example.Test", Type: "a", Value: "192.0.2.1"},
		{Name: "other.example.test.", Type: "AAAA", Value: "2001:db8::1"},
	}
	ctx := t.Context()
	db, err := store.Open(ctx, t.TempDir(), desired)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	manager, err := auth.New(ctx, db, auth.Settings{
		PublicURL: origin, Issuer: issuer, ClientID: "console", ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := runtime.Open(ctx, db, func(state *config.State, _ *contract.View) (*contract.View, error) {
		for _, r := range state.Desired.Records {
			if r.Name == "failure.example.test." {
				return nil, errors.New("private compiler detail")
			}
		}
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
	base, err := p.Update(ctx, 0, func(state *config.State) error {
		state.Devices = map[string]config.Device{"cam": {ID: "cam", Canonical: "cam", Controller: "unifi", Connected: true,
			Addresses: []config.Address{{IP: netip.MustParseAddr("192.0.2.10"), Active: true, Publish: true}}}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.View().Local.Lookup("cam.example.test.", dns.TypeA).Answer) != 1 {
		t.Fatal("missing UniFi fixture")
	}
	listener, err := dnsserver.Listen(dnsserver.Options{Address: "127.0.0.1:0", Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, View: p.View})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Shutdown(context.Background()) })
	handler := New(manager, nil, Hooks{ManagementAPI: true, Snapshot: p.Snapshot, Update: p.Update, Revision: p.Revision, ManagementMaxPageSize: 2})

	// Exercise the same edits through REST status codes and MCP tool results.
	call := func(tool, method, route, credential, args string, status int, want string) dnsRecordsData {
		t.Helper()
		httpStatus := status
		if transport == "MCP" {
			method, route = "POST", mcpPath
			args = fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, args)
			if status != 403 {
				httpStatus = 200
			}
		} else if method == "GET" {
			args = ""
		}
		w := managementRequest(t, handler, method, route, credential, args, httpStatus)
		if status == 403 {
			if challenge := w.Header().Get("WWW-Authenticate"); !strings.Contains(challenge, `scope="`+want+`"`) {
				t.Fatalf("unexpected challenge %s, want %s", challenge, want)
			}
			return dnsRecordsData{}
		}
		raw := w.Body.Bytes()
		if transport == "MCP" {
			var reply struct {
				Result struct {
					Content json.RawMessage `json:"structuredContent"`
					IsError bool            `json:"isError"`
				} `json:"result"`
			}
			if err := json.Unmarshal(raw, &reply); err != nil || reply.Result.IsError != (status != 200) {
				t.Fatalf("unexpected MCP response %s (%v)", raw, err)
			}
			raw = reply.Result.Content
		}
		if status != 200 {
			var problem managementError
			if err := json.Unmarshal(raw, &problem); err != nil || problem.Status != status ||
				!strings.Contains(problem.Message, want) || strings.Contains(problem.Message, "private compiler detail") {
				t.Fatalf("expected %d and %q, got %s", status, want, raw)
			}
			return dnsRecordsData{}
		}
		var data dnsRecordsData
		if err := json.Unmarshal(raw, &data); err != nil || data.Records == nil {
			t.Fatalf("invalid DNS records response %s (%v)", raw, err)
		}
		return data
	}
	patch := func(rev uint64, changes string, status int, want string) dnsRecordsData {
		t.Helper()
		args := fmt.Sprintf(`{"revision":%d,%s}`, rev, changes)
		return call("update_dns_records", "PATCH", path, writer, args, status, want)
	}

	for _, scopes := range []string{managementRead, managementRead + " " + managementPolicyWrite, managementPolicyWrite, managementDNSWrite} {
		call("update_dns_records", "PATCH", path, token(scopes), "{}", 403, managementRead+" "+managementDNSWrite)
	}
	for _, credential := range []string{writer, token(managementDNSWrite)} {
		call("update_policies", "PATCH", managementPrefix+"/policies", credential, "{}", 403, managementRead+" "+managementPolicyWrite)
	}
	call("list_dns_records", "GET", path, token(managementDNSWrite), "{}", 403, managementRead)
	list := call("list_dns_records", "GET", path, read, "{}", 200, "")
	if list.Revision != base || len(list.Records) != 2 || list.Next != 0 || list.Records[0].Name != "node.example.test." {
		t.Fatalf("expected only manual records, got %+v", list)
	}
	call("list_dns_records", "GET", path+"?limit=3", read, `{"limit":3}`, 400, "limit")
	call("update_dns_records", "PATCH", path, writer, `{"upsert":[{}]}`, 400, "revision")
	patch(base, `"upsert":[],"delete":[]`, 400, "at least one")
	patch(base, `"records":[]`, 400, "arguments")
	patch(base, `"delete":`+jsonText(make([]dnsRecordDelete, 1001)), 400, "1000")
	const add = `"upsert":[{"name":"App.example.test","type":"CNAME","value":"NODE.example.test."}]`
	data := patch(base, add, 200, "")
	alias := config.Record{Name: "app.example.test.", Type: "CNAME", Value: "node.example.test."}
	if data.Revision != base+1 || !reflect.DeepEqual(data.Records, []config.Record{alias}) {
		t.Fatalf("added alias: %+v", data)
	}
	query := new(dns.Msg).SetQuestion(alias.Name, dns.TypeA)
	answer, _, err := (&dns.Client{Timeout: time.Second}).ExchangeContext(ctx, query, listener.Address())
	if err != nil || len(answer.Answer) != 2 || answer.Answer[0].(*dns.CNAME).Target != alias.Value || answer.Answer[1].(*dns.A).A.String() != "192.0.2.1" {
		t.Fatalf("live DNS answer = %v (%v)", answer, err)
	}
	var count int
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_audit
		WHERE account = ? AND operation = 'api-edit-dns-records' AND result = 'success' AND revision = ?`, issuer+"|operator", data.Revision).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count = %d (%v)", count, err)
	}
	patch(base, add, 409, "Reload the DNS records")
	data = patch(base+1, `"upsert":[{"name":"app.example.TEST.","type":"cname","value":"node.example.test"}]`, 200, "")
	if data.Revision != base+1 || p.Revision() != base+1 {
		t.Fatal("repeated upsert created a revision")
	}

	before := p.Snapshot()
	for _, tc := range []struct{ change, message string }{
		{`"delete":[{"name":"app.example.test","type":"CNAME"}],"upsert":[{"name":"new.example.test","type":"A","value":"192.0.2.4"},{"name":"bad.example.test","type":"A","value":"2001:db8::1"}]`, "bad.example.test."},
		{`"delete":[{"name":"app.example.test","type":"CNAME"}],"upsert":[{"name":"node.example.test","type":"CNAME","value":"other.example.test"}]`, "conflicts"},
		{`"upsert":[{"name":"failure.example.test","type":"A","value":"192.0.2.3"}]`, "could not be compiled"},
		{`"upsert":[{"name":"app.example.test","type":"A","value":"192.0.2.3"}]`, "app.example.test."},
		{`"upsert":[{"name":"app.example.test","type":"CNAME","value":"APP.EXAMPLE.TEST."}]`, "itself"},
		{`"delete":[{"name":"gone.example.test","type":"A"}]`, "gone.example.test."},
		{`"delete":[{"name":"node.example.test","type":"A","value":"192.0.2.99"}]`, "192.0.2.99"},
		{`"delete":[{"name":"node.example.test","type":"A","value":null}]`, "nonempty"},
		{`"upsert":[{"name":"node.example.test","type":"A","value":"192.0.2.2","ttl":90}]`, "TTLs"},
	} {
		patch(base+1, tc.change, 422, tc.message)
		if !reflect.DeepEqual(p.Snapshot(), before) {
			t.Fatalf("failed change modified state: %s", tc.change)
		}
	}

	data = patch(base+1, `"upsert":[{"name":"app.example.test","type":"CNAME","value":"other.example.test","ttl":120,"public":true}]`, 200, "")
	alias.Value, alias.TTL, alias.Public = "other.example.test.", 120, true
	if data.Revision != base+2 || !reflect.DeepEqual(data.Records, []config.Record{alias}) {
		t.Fatalf("replaced alias: %+v", data)
	}
	data = patch(base+2, `"delete":[{"name":"APP.example.test.","type":"CNAME","value":"Other.example.test"}]`, 200, "")
	if data.Revision != base+3 || len(data.Records) != 0 {
		t.Fatalf("deleted alias: %+v", data)
	}

	data = patch(base+3, `"upsert":[{"name":"NODE.example.test.","type":"A","value":"192.0.2.2"}]`, 200, "")
	if data.Revision != base+4 || len(data.Records) != 2 {
		t.Fatalf("second address: %+v", data)
	}
	page := call("list_dns_records", "GET", path+"?name=OdE&type=a&limit=1", read, `{"name":"OdE","type":"a","limit":1}`, 200, "")
	if len(page.Records) != 1 || page.Next == 0 || page.Records[0].Value != "192.0.2.1" {
		t.Fatalf("first page: %+v", page)
	}
	page = call("list_dns_records", "GET", fmt.Sprintf("%s?name=OdE&type=a&limit=1&after=%d", path, page.Next), read, fmt.Sprintf(`{"name":"OdE","type":"a","limit":1,"after":%d}`, page.Next), 200, "")
	if len(page.Records) != 1 || page.Next != 0 || page.Records[0].Value != "192.0.2.2" {
		t.Fatalf("last page: %+v", page)
	}
	data = patch(base+4, `"delete":[{"name":"node.example.test","type":"A","value":"192.0.2.1"}],"upsert":[
		{"name":"node.example.test","type":"A","value":"192.0.2.2","ttl":180},
		{"name":"node.example.test","type":"A","value":"192.0.2.3","ttl":180}]`, 200, "")
	if data.Revision != base+5 || len(data.Records) != 2 || data.Records[0].TTL != 180 || data.Records[0].Value != "192.0.2.2" || data.Records[1].Value != "192.0.2.3" {
		t.Fatalf("address and TTL change: %+v", data)
	}
	data = patch(base+5, `"delete":[{"name":"Node.example.test","type":"A"}]`, 200, "")
	if data.Revision != base+6 || len(data.Records) != 0 {
		t.Fatalf("removed address set: %+v", data)
	}
	desired.Records = desired.Records[1:]
	if got := p.Snapshot().Desired; !reflect.DeepEqual(got, desired) {
		t.Fatalf("unrelated settings changed: %+v", got)
	}
}

func TestDNSRecordValueMatching(t *testing.T) {
	current := []config.Record{
		{Name: "V6.example.test", Type: "AAAA", Value: "2001:db8:0:0::1"},
		{Name: "1.2.0.192.in-addr.arpa.", Type: "PTR", Value: "Node.example.test"},
	}
	retry := dnsRecordsPatch{Upsert: []config.Record{
		{Name: "v6.example.test.", Type: "AAAA", Value: "2001:db8::1"},
		{Name: "1.2.0.192.in-addr.arpa", Type: "PTR", Value: "node.example.test."},
	}}
	records, _, err := retry.apply(current)
	if err != nil || !reflect.DeepEqual(records, current) {
		t.Fatalf("equivalent upserts changed original records: %+v (%v)", records, err)
	}
	add := dnsRecordsPatch{Upsert: []config.Record{
		{Name: "v6.example.test.", Type: "AAAA", Value: "2001:db8::2"},
		{Name: "1.2.0.192.in-addr.arpa.", Type: "PTR", Value: "other.example.test."},
	}}
	records, _, err = add.apply(current)
	if err != nil || len(records) != 4 {
		t.Fatalf("additional values: %+v (%v)", records, err)
	}
	remove := dnsRecordsPatch{Delete: []dnsRecordDelete{
		{Name: "v6.example.test", Type: "AAAA", Value: json.RawMessage(`"2001:db8::1"`)},
		{Name: "1.2.0.192.in-addr.arpa", Type: "ptr", Value: json.RawMessage(`"NODE.example.test."`)},
	}}
	records, affected, err := remove.apply(records)
	if err != nil || !reflect.DeepEqual(records, add.Upsert) || !reflect.DeepEqual(affected, records) {
		t.Fatalf("remaining records: %+v, affected: %+v (%v)", records, affected, err)
	}
}
