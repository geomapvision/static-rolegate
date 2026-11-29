package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
)

func loadTestRules(t *testing.T) *Rules {
	t.Helper()
	raw, err := os.ReadFile("rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRules(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func set(roles ...string) map[string]bool {
	m := map[string]bool{}
	for _, r := range roles {
		m[r] = true
	}
	return m
}

func TestDecide(t *testing.T) {
	r := loadTestRules(t)
	cases := []struct {
		name  string
		roles map[string]bool
		uri   string
		allow bool
		why   string
	}{
		{"no docs role", set("docs_admin"), "/admin/", false, "no_required_role"},
		{"landing", set("docs"), "/", true, "ok"},
		{"landing index", set("docs"), "/index.html", true, "ok"},
		{"guide", set("docs"), "/guide/en/index.html", true, "ok"},
		{"root wildcard is not open", set("docs"), "/admin/x.html", false, "path_denied"},
		{"editor own", set("docs", "docs_editor"), "/editor/en/", true, "ok"},
		{"editor not admin", set("docs", "docs_editor"), "/admin/", false, "path_denied"},
		{"editor not clients", set("docs", "docs_editor"), "/clients/example/latest/", false, "path_denied"},
		{"admin sees admin", set("docs", "docs_admin"), "/admin/guide.pdf", true, "ok"},
		{"admin not clients", set("docs", "docs_admin"), "/clients/example/", false, "path_denied"},
		{"client admin", set("docs", "docs_client_example"), "/clients/example/v1/MANIFEST.json", true, "ok"},
		{"bare dir", set("docs", "docs_editor"), "/editor", true, "ok"},
		{"prefix lookalike", set("docs", "docs_editor"), "/editorx/", false, "path_denied"},
		{"prefix boundary dash", set("docs", "docs_admin"), "/admin-x/", false, "path_denied"},
		{"prefix boundary file", set("docs", "docs_admin"), "/adminfoo.pdf", false, "path_denied"},
		{"traversal", set("docs", "docs_editor"), "/editor/../admin/", false, "bad_path"},
		{"encoded traversal", set("docs", "docs_editor"), "/editor/%2e%2e/admin/", false, "bad_path"},
		{"double encoded traversal", set("docs", "docs_editor"), "/editor/%252e%252e/admin/", false, "bad_path"},
		{"double encoded slash", set("docs", "docs_editor"), "/editor%252fen/", false, "bad_path"},
		{"double encoded percent", set("docs", "docs_editor"), "/editor/%25", false, "bad_path"},
		{"encoded slash ok", set("docs", "docs_editor"), "/editor%2Fen/", true, "ok"},
		{"query ignored", set("docs", "docs_editor"), "/admin/?x=/editor/", false, "path_denied"},
		{"double slash", set("docs", "docs_editor"), "//admin/", false, "path_denied"},
		{"bad escape", set("docs", "docs_editor"), "/editor/%zz", false, "bad_path"},
		{"missing uri", set("docs"), "", false, "bad_path"},
		{"missing uri no role", set("docs_admin"), "", false, "bad_path"},
	}
	for _, c := range cases {
		d := r.Decide(c.roles, c.uri)
		if d.Allowed != c.allow || d.Reason != c.why {
			t.Errorf("%s: %q -> allowed=%v reason=%s, want %v %s", c.name, c.uri, d.Allowed, d.Reason, c.allow, c.why)
		}
	}
}

func TestParseRulesRejects(t *testing.T) {
	for _, tc := range []struct {
		name string
		y    string
		bad  string
	}{
		{"unknown common key", "required_role: docs\ncomon: [/]", ""},
		{"unknown role key", "required_role: docs\nrole: {a: [/x/]}", ""},
		{"missing required_role", "roles: {a: [/x/]}", ""},
		{"empty role name", "required_role: docs\nroles: {\"\": [/x/]}", ""},
		{"role prefix without slash", "required_role: docs\nroles: {a: [x/]}", ""},
		{"common prefix without slash", "required_role: docs\ncommon: [x]", ""},
		{"empty prefix", "required_role: docs\ncommon: [\"\"]", ""},
		{"prefix without trailing slash", "required_role: docs\ncommon: [/admin]", "/admin"},
		{"prefix with double slash", "required_role: docs\ncommon: [/admin//]", "/admin//"},
		{"prefix with dot segment", "required_role: docs\ncommon: [/admin/./]", "/admin/./"},
		{"prefix with dotdot", "required_role: docs\ncommon: [/admin/../x/]", "/admin/../x/"},
		{"prefix with percent", "required_role: docs\ncommon: [/admin/%2e/]", "/admin/%2e/"},
		{"prefix with backslash", "required_role: docs\ncommon: [\"/admin\\\\x/\"]", "/admin\\x/"},
		{"prefix with NUL", "required_role: docs\ncommon: [\"/admin\\0x/\"]", ""},
	} {
		_, err := ParseRules([]byte(tc.y))
		if err == nil {
			t.Errorf("%s: accepted %q", tc.name, tc.y)
			continue
		}
		if tc.bad != "" && !strings.Contains(err.Error(), strconv.Quote(tc.bad)) {
			t.Errorf("%s: error %q does not name %q", tc.name, err, tc.bad)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	for _, ok := range []string{"/", "/admin/", "/clients/example/"} {
		if err := validatePrefix(ok); err != nil {
			t.Errorf("rejected %q: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "admin/", "/admin", "/admin//", "/admin/./", "/admin/../x/",
		"/admin/%2e/", "/admin\\x/", "/admin\x00x/",
	} {
		if err := validatePrefix(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRolesFromClaims(t *testing.T) {
	claims := map[string]json.RawMessage{
		genericRolesClaim:                      json.RawMessage(`{"docs":{"1":"a"},"other":{"1":"a"}}`),
		"urn:zitadel:iam:org:project:42:roles": json.RawMessage(`{"docs":{"1":"a"},"docs_admin":{"1":"a"}}`),
		"urn:zitadel:iam:org:project:99:roles": json.RawMessage(`{"docs_client_example":{"1":"a"}}`),
	}
	got := RolesFromClaims(claims, "42")
	if !got["docs"] || !got["docs_admin"] || got["other"] || got["docs_client_example"] {
		t.Errorf("project-scoped roles: %v", got)
	}
	if got = RolesFromClaims(claims, "7"); len(got) != 0 {
		t.Errorf("missing project claim must not fall back to the generic claim: %v", got)
	}
	if got = RolesFromClaims(claims, ""); !got["docs"] || !got["other"] {
		t.Errorf("generic roles: %v", got)
	}
	if len(RolesFromClaims(map[string]json.RawMessage{genericRolesClaim: json.RawMessage(`["docs"]`)}, "")) != 0 {
		t.Error("array claim must not yield roles")
	}
	if len(RolesFromClaims(map[string]json.RawMessage{genericRolesClaim: json.RawMessage(`["docs"]`)}, "42")) != 0 {
		t.Error("array project claim must not yield roles")
	}
}

func claims(kv ...string) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = json.RawMessage(kv[i+1])
	}
	return m
}

func TestCheckAuthorizedParty(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]json.RawMessage
		ok     bool
	}{
		{"azp match", claims("azp", `"client"`, "aud", `"client"`), true},
		{"azp match with several audiences", claims("azp", `"client"`, "aud", `["client","project"]`), true},
		{"azp mismatch", claims("azp", `"other"`, "aud", `"client"`), false},
		{"azp wrong type", claims("azp", `["client"]`, "aud", `"client"`), false},
		{"azp empty", claims("azp", `""`, "aud", `"client"`), false},
		{"no azp, string aud", claims("aud", `"client"`), true},
		{"no azp, one element aud", claims("aud", `["client"]`), true},
		{"no azp, other aud", claims("aud", `"other"`), false},
		{"no azp, several audiences", claims("aud", `["client","project"]`), false},
		{"no azp, empty aud array", claims("aud", `[]`), false},
		{"no azp, no aud", claims(), false},
		// Zitadel JWT access token shape: client_id, no azp, aud = client + projects.
		{"zitadel client_id match", claims("client_id", `"client"`, "aud", `["project-a","client","project-b"]`), true},
		{"zitadel client_id of another app", claims("client_id", `"other"`, "aud", `["project-a","client"]`), false},
		{"client_id wrong type", claims("client_id", `["client"]`, "aud", `"client"`), false},
		{"azp wins over client_id", claims("azp", `"other"`, "client_id", `"client"`, "aud", `"client"`), false},
	} {
		err := checkAuthorizedParty(tc.claims, "client")
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

func TestValidateOIDCConfig(t *testing.T) {
	if err := validateOIDCConfig("https://issuer.example.com", "client", "project"); err != nil {
		t.Errorf("valid config: %v", err)
	}
	if err := validateOIDCConfig("https://issuer.example.com", "client", ""); err != nil {
		t.Errorf("valid config without project: %v", err)
	}
	for _, tc := range []struct{ issuer, audience, project string }{
		{"", "client", ""},
		{"https://issuer.example.com", "", ""},
		{"https://issuer.example.com", "project", "project"},
	} {
		if err := validateOIDCConfig(tc.issuer, tc.audience, tc.project); err == nil {
			t.Errorf("accepted issuer=%q audience=%q project=%q", tc.issuer, tc.audience, tc.project)
		}
	}
}

func TestOIDCFetchKind(t *testing.T) {
	for p, want := range map[string]string{
		"/.well-known/openid-configuration": "discovery",
		"/oauth/v2/keys":                    "jwks",
		"/jwks.json":                        "jwks",
		"/oauth/v2/token":                   "other",
	} {
		if got := oidcFetchKind(p); got != want {
			t.Errorf("kind of %q = %q, want %q", p, got, want)
		}
	}
}

func TestLogPath(t *testing.T) {
	if got := logPath("/admin/secret?token=abc#frag"); got != "/admin/secret" {
		t.Errorf("query and fragment not stripped: %q", got)
	}
	if got := logPath("/editor/?x=1"); got != "/editor/" {
		t.Errorf("normalised path changed: %q", got)
	}
	long := "/" + strings.Repeat("a", 300)
	if got := logPath(long); len(got) != 256 {
		t.Errorf("long path length %d, want 256", len(got))
	}
	if got := logPath("/editor/%252e%252e/x?q=1"); strings.ContainsAny(got, "?#") {
		t.Errorf("bad path log still has query or fragment: %q", got)
	}
}

type fakeVerifier struct {
	claims map[string]json.RawMessage
	err    error
}

func (f fakeVerifier) Verify(context.Context, string) (map[string]json.RawMessage, error) {
	return f.claims, f.err
}

func TestHandler(t *testing.T) {
	r := loadTestRules(t)
	ok := fakeVerifier{claims: map[string]json.RawMessage{
		genericRolesClaim: json.RawMessage(`{"docs":{},"docs_editor":{}}`)}}
	cases := []struct {
		name   string
		v      Verifier
		token  string
		uri    string
		status int
	}{
		{"no token", ok, "", "/", 401},
		{"bad token", fakeVerifier{err: errors.New("sig")}, "x", "/", 401},
		{"allowed", ok, "Bearer t", "/editor/en/", 200},
		{"forbidden", ok, "t", "/admin/", 403},
		{"missing uri", ok, "t", "", 403},
		{"double encoded", ok, "t", "/editor/%252e%252e/admin/", 403},
	}
	for _, c := range cases {
		h, err := NewHandler(r, c.v, "")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if c.token != "" {
			req.Header.Set(tokenHeader, c.token)
		}
		if c.uri != "" {
			req.Header.Set(uriHeader, c.uri)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.status {
			t.Errorf("%s: status %d, want %d", c.name, rec.Code, c.status)
		}
	}
}

func TestHandlerProjectScope(t *testing.T) {
	r := loadTestRules(t)
	// The generic claim holds the required role, but a project id is set and
	// the scoped claim is missing: no roles, so the request is denied.
	v := fakeVerifier{claims: map[string]json.RawMessage{
		genericRolesClaim: json.RawMessage(`{"docs":{},"docs_editor":{}}`)}}
	h, err := NewHandler(r, v, "42")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(tokenHeader, "t")
	req.Header.Set(uriHeader, "/guide/")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("status %d, want 403", rec.Code)
	}
}
