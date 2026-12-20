package connect

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"go.seamlessconnect.org/seamless/dc/apply"
	"go.seamlessconnect.org/seamless/dc/dnszone"
	dctemplate "go.seamlessconnect.org/seamless/dc/template"
)

func TestRequest(t *testing.T) {
	s := &server{own: &own{}}

	tests := []struct {
		raw  string
		want apply.Request
	}{
		{"", apply.Request{Params: map[string]string{}}},
		{"domain=example.org&IP=192.0.2.1&text=a%3Db+c", apply.Request{Params: map[string]string{"IP": "192.0.2.1", "text": "a=b c"}}},
		{"host=www&groupId=a,+b+,,c", apply.Request{Host: "www", GroupIDs: []string{"a", "b", "c"}, Params: map[string]string{}}},
		{"groupId=", apply.Request{Params: map[string]string{}}},
		{"flag&&x=1", apply.Request{Params: map[string]string{"flag": "", "x": "1"}}},
		{
			"providerId=p&serviceId=s&redirect_uri=https%3A%2F%2Fservice.example&state=st&providerName=P&serviceName=S" +
				"&sig=c2ln&key=_dck1&crit=x&client_id=c&response_type=code&scope=s&ProviderName=P&SIG=s",
			apply.Request{Params: map[string]string{}},
		},
		{"%68ost=www", apply.Request{Host: "www", Params: map[string]string{}}},
		{"Host=www", apply.Request{Params: map[string]string{}}},
		{"groupid=a", apply.Request{Params: map[string]string{}}},
		{"my+var=a+b", apply.Request{Params: map[string]string{"my var": "a b"}}},
	}

	for _, tt := range tests {
		got, err := s.request("example.org", tt.raw)
		if err != nil {
			t.Errorf("%q: %v", tt.raw, err)
			continue
		}

		tt.want.Domain, tt.want.Query = "example.org", tt.raw
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%q:\n got %+v\nwant %+v", tt.raw, got, tt.want)
		}
	}

	for _, raw := range []string{"a=1&a=2", "host=a&host=b", "a=1&%61=2", "a=%zz", "%zz=1", "crit=", "crit=a,,b", "a=1&crit=a,"} {
		if _, err := s.request("example.org", raw); !errors.Is(err, errQuery) {
			t.Errorf("%q: %v; want errQuery", raw, err)
		}
	}
}

func TestCrit(t *testing.T) {
	s := &server{own: &own{}}

	for raw, want := range map[string]error{
		"IP=1&vnd.example.dryRun=1":                                             nil,
		"IP=1&vnd.example.dryRun=1&crit=vnd.example.dryRun":                     errCritical,
		"IP=1&dc.future=1&crit=IP,dc.future":                                    errCritical,
		"IP=1&crit=vnd.example.dryRun":                                          nil,
		"IP=1&host=www&crit=IP,host,domain,crit":                                nil,
		"IP=1&crit=vnd.example.dryRun&vnd.example.dryRun=1&sig=x":               errCritical,
		"IP=1&vnd.example.dryRun=1&crit=vnd.example.dryRun.more,IP":             nil,
		"IP=1&redirect_uri=x&state=s&groupId=a&crit=redirect_uri,state,groupId": nil,
		"IP=1&scope=readonly&crit=scope":                                        errCritical,
		"IP=1&client_id=x&crit=client_id":                                       errCritical,
		"IP=1&response_type=code&crit=response_type":                            errCritical,
		"IP=1&providerName=Other&crit=providerName":                             errCritical,
		"IP=1&serviceName=Other&crit=serviceName":                               errCritical,
		"IP=1&crit=scope":                       nil,
		"IP=1&Host=www&crit=Host":               errCritical,
		"IP=1&groupid=a&crit=groupid":           errCritical,
		"IP=1&REDIRECT_URI=x&crit=REDIRECT_URI": errCritical,
	} {
		if _, err := s.request("example.org", raw); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Errorf("%q: %v; want %v", raw, err, want)
		}
	}
}

func TestNewPreview(t *testing.T) {
	tmpl := &dctemplate.Template{ServiceName: "Web", ProviderName: "Service"}

	got := newPreview(tmpl, "Fake DNS", "example.org", &apply.Result{
		Added: []dnszone.Record{
			{Name: "www.example.org.", Type: dnszone.TypeCNAME, TTL: 300, Data: "web.example.net."},
			{Name: "example.org.", Type: dnszone.TypeA, TTL: 300, Data: "192.0.2.1"},
			{Name: "Example.org.", Type: dnszone.TypeREDIR301, Data: "https://www.example.org"},
			{Name: "example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"b=2"`},
			{Name: "example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"c=3"`},
		},
		Deleted: []dnszone.Record{
			{Name: "example.org.", Type: dnszone.TypeA, TTL: 3600, Data: "198.51.100.7"},
			{Name: "WWW.example.org.", Type: dnszone.TypeCNAME, TTL: 300, Data: "old.example.net."},
			{Name: "example.org.", Type: dnszone.TypeTXT, TTL: 300, Data: `"a=1"`},
			{Name: "old.example.org.", Type: dnszone.TypeA, TTL: 60, Data: "198.51.100.8"},
		},
	}, "https://service.example/back")

	want := []change{
		{Kind: "replace", Name: "@", Type: "A", Current: &value{"198.51.100.7", "3600"}, Proposed: &value{"192.0.2.1", "300"}},
		{Kind: "add", Name: "@", Type: "REDIR301", Proposed: &value{Data: "https://www.example.org"}},
		{Kind: "remove", Name: "@", Type: "TXT", Current: &value{`"a=1"`, "300"}},
		{Kind: "add", Name: "@", Type: "TXT", Proposed: &value{`"b=2"`, "300"}},
		{Kind: "add", Name: "@", Type: "TXT", Proposed: &value{`"c=3"`, "300"}},
		{Kind: "remove", Name: "old", Type: "A", Current: &value{"198.51.100.8", "60"}},
		{Kind: "replace", Name: "WWW", Type: "CNAME", Current: &value{"old.example.net.", "300"}, Proposed: &value{"web.example.net.", "300"}},
	}

	if !reflect.DeepEqual(got.Changes, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got.Changes, want)
	}

	if want := "3 records to add, 2 to replace, 2 to remove"; got.Summary != want || !got.Apex || got.Verified ||
		got.Service != "Web" || got.Domain != "example.org" || got.Return != "https://service.example/back" {
		t.Errorf("summary %q, apex %v, verified %v, return %q", got.Summary, got.Apex, got.Verified, got.Return)
	}

	signed := newPreview(&dctemplate.Template{SyncPubKeyDomain: "keys.example"}, "Fake DNS", "example.org", &apply.Result{
		Added: []dnszone.Record{{Name: "www.example.org.", Type: dnszone.TypeCNAME, TTL: 300, Data: "web.example.net."}},
	}, "")
	if !signed.Verified || signed.Apex {
		t.Errorf("signed: verified %v, apex %v", signed.Verified, signed.Apex)
	}

	for changes, want := range map[*[]change]string{
		{}:                                   "",
		{{Kind: "replace"}}:                  "1 record to replace",
		{{Kind: "remove"}, {Kind: "remove"}}: "2 records to remove",
		{{Kind: "add"}, {Kind: "remove"}}:    "1 record to add, 1 to remove",
	} {
		if got := summary(*changes); got != want {
			t.Errorf("summary(%v) = %q; want %q", *changes, got, want)
		}
	}
}

func TestRelative(t *testing.T) {
	for name, want := range map[string]string{
		"example.org.":       "@",
		"Example.ORG":        "@",
		"www.example.org.":   "www",
		"a.b.Example.org":    "a.b",
		"xxexample.org.":     "xxexample.org",
		"example.org.other.": "example.org.other",
	} {
		if got := relative(name, "example.org"); got != want {
			t.Errorf("relative(%q) = %q; want %q", name, got, want)
		}
	}
}

func TestBack(t *testing.T) {
	unsigned := &dctemplate.Template{SyncRedirectDomain: "service.example, Other.Example."}
	signed := &dctemplate.Template{SyncPubKeyDomain: "keys.example"}
	secure, local := &server{secure: true}, &server{}

	const params = "error=access_denied&error_description=read_only%3A+Seamless+Connect+does+not+apply+changes+yet"

	tests := []struct {
		s    *server
		t    *dctemplate.Template
		raw  string
		want string
	}{
		{secure, unsigned, "", ""},
		{secure, unsigned, "redirect_uri=https%3A%2F%2Fapp.service.example%2Fdone&state=a+b%26c",
			"https://app.service.example/done?" + params + "&state=a+b%26c"},
		{secure, unsigned, "redirect_uri=https%3A%2F%2Fother.example%2Fdone%3Fx%3D1",
			"https://other.example/done?x=1&" + params},
		{secure, unsigned, "redirect_uri=https%3A%2F%2Fevil.example%2Fdone", ""},
		{secure, unsigned, "redirect_uri=https%3A%2F%2Fservice.example.evil.example%2F", ""},
		{secure, signed, "redirect_uri=https%3A%2F%2Fanywhere.example%2F", "https://anywhere.example/?" + params},
		{secure, signed, "unverified redirect_uri=https%3A%2F%2Fanywhere.example%2F", ""},
		{secure, unsigned, "redirect_uri=http%3A%2F%2Fservice.example%2F", ""},
		{local, unsigned, "redirect_uri=http%3A%2F%2Fservice.example%2F", "http://service.example/?" + params},
		{secure, signed, "redirect_uri=javascript%3Aalert(1)", ""},
		{secure, signed, "redirect_uri=%2F%2Fservice.example%2F", ""},
		{secure, signed, "redirect_uri=https%3A%2F%2Fuser%40service.example%2F", ""},
		{secure, signed, "redirect_uri=https%3A%2F%2Fservice.example%2F%23top", ""},
		{secure, signed, "redirect_uri=https%3A%2F%2F%2Fdone", ""},
		{secure, signed, "redirect_uri=%zz", ""},
	}

	for _, tt := range tests {
		raw, unverified := strings.CutPrefix(tt.raw, "unverified ")

		signed := tt.t.SyncPubKeyDomain != "" && !unverified
		if got := tt.s.back(tt.t, raw, signed, "access_denied", "read_only: Seamless Connect does not apply changes yet"); got != tt.want {
			t.Errorf("back(%q) =\n %q; want\n %q", tt.raw, got, tt.want)
		}
	}
}
