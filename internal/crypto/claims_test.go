package crypto

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func strp(s string) *string { return &s }

func TestCommissionRoles(t *testing.T) {
	cases := map[string][]string{
		"workspace":                  {RoleAgent},
		"agent-container":            {RoleAgent},
		"refinement":                 {RoleAgent},
		"desk-session":               {RoleAgent},
		"named-agent":                {RoleAgent},
		"project-agent":              {RoleAgent},
		"node-mirror":                {RoleAgent},
		"workspace-admin":            {RoleAgent, RoleAdminAgent},
		"desk-delivery":              {RoleAgent, RoleDesk, RoleDeskAdmin},
		"ci-run":                     {RoleCIRun},
		"bootstrap-publish":          {RoleCIRun},
		ContextKindRepoRead:          {RoleGitRead},
		"target-runner":              {RoleTargetRunner},
		"target-runner-registration": {RoleTargetRunnerReg},
		"some-other-kind":            nil,
		"":                           nil,
		"Workspace":                  nil,
		"Workspace-Admin":            nil,
	}
	for kind, want := range cases {
		if got := CommissionRoles(kind); !reflect.DeepEqual(got, want) {
			t.Errorf("CommissionRoles(%q) = %v, want %v", kind, got, want)
		}
	}
}

func TestCommissionRolesPrivilegeIsolation(t *testing.T) {
	for kind := range map[string]bool{"workspace": true, "agent-container": true, "refinement": true, "desk-session": true,
		"named-agent": true, "project-agent": true, "node-mirror": true, "ci-run": true, "desk-delivery": true,
		"target-runner": true, ContextKindRepoRead: true} {
		for _, r := range CommissionRoles(kind) {
			if r == RoleAdminAgent || r == RoleAdmin {
				t.Errorf("%s must not carry %s", kind, r)
			}
			if r == RoleDeskAdmin && kind != "desk-delivery" {
				t.Errorf("%s must not carry %s", kind, r)
			}
		}
	}
}

func TestValidServiceClientID(t *testing.T) {
	cases := map[string]bool{
		"dev-qits-ci":            true,
		"a":                      true,
		strings.Repeat("a", 128): true,
		strings.Repeat("a", 129): false,
		"":                       false,
		"1abc":                   false,
		"Abc":                    false,
		"a_b":                    false,
		"dyn-abc":                false,
		"clients/x":              false,
		"a b":                    false,
	}
	for in, want := range cases {
		if got := ValidServiceClientID(in); got != want {
			t.Errorf("ValidServiceClientID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestValidContextKind(t *testing.T) {
	cases := map[string]bool{
		"workspace": true, "ci-run": true, strings.Repeat("a", 32): true, strings.Repeat("a", 33): false,
		"": false, "Workspace": false, "1x": false, "a_b": false,
	}
	for in, want := range cases {
		if got := ValidContextKind(in); got != want {
			t.Errorf("ValidContextKind(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestValidFixedSubjectContextID(t *testing.T) {
	cases := map[string]bool{
		"proj-agent": true, "a-b": true, "qits-main": true,
		"": false, "noDash": false, "-b": false, "a-": false, "A-b": false,
		"a-" + strings.Repeat("b", 33): false,
	}
	for in, want := range cases {
		if got := ValidFixedSubjectContextID(in); got != want {
			t.Errorf("ValidFixedSubjectContextID(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestPKCESyntax(t *testing.T) {
	ch := strings.Repeat("A", 43)
	if !ValidCodeChallenge(ch) || !ValidCodeChallenge(strings.Repeat("a-_", 42)) {
		t.Error("valid challenge refused")
	}
	for _, bad := range []string{"", strings.Repeat("A", 42), strings.Repeat("A", 129), strings.Repeat("A", 42) + "=", strings.Repeat("A", 42) + "."} {
		if ValidCodeChallenge(bad) {
			t.Errorf("challenge %q accepted", bad)
		}
	}
	if !ValidCodeVerifier(strings.Repeat("a", 42)+"~") || !ValidCodeVerifier(strings.Repeat("a.", 64)) {
		t.Error("valid verifier refused")
	}
	for _, bad := range []string{"", strings.Repeat("a", 42), strings.Repeat("a", 129), strings.Repeat("a", 42) + "+", strings.Repeat("a", 42) + " "} {
		if ValidCodeVerifier(bad) {
			t.Errorf("verifier %q accepted", bad)
		}
	}
}

func TestLoggableClientID(t *testing.T) {
	cases := map[string]string{
		"dev-qits-ci":            "dev-qits-ci",
		"a.b_c-d":                "a.b_c-d",
		"":                       "<malformed>",
		"evil\nline":             "<malformed>",
		"a b":                    "<malformed>",
		strings.Repeat("a", 129): "<malformed>",
	}
	for in, want := range cases {
		if got := LoggableClientID(in); got != want {
			t.Errorf("LoggableClientID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSlug(t *testing.T) {
	cases := map[string]string{
		"Hello World":                 "hello-world",
		"  --a--b--  ":                "a-b",
		"UPPER_case.123":              "upper-case-123",
		"":                            "x",
		"***":                         "x",
		"é":                           "x",
		strings.Repeat("a", 40):       strings.Repeat("a", 24),
		"aaaaaaaaaaaaaaaaaaaaaaa-bbb": "aaaaaaaaaaaaaaaaaaaaaaa",
		"trailing-":                   "trailing",
	}
	for in, want := range cases {
		got := Slug(in)
		if got != want {
			t.Errorf("Slug(%q) = %q, want %q", in, got, want)
		}
		if len(got) > MaxSlugLength {
			t.Errorf("Slug(%q) too long: %q", in, got)
		}
	}
}

func TestValidateClaims(t *testing.T) {
	t.Run("nothing stated", func(t *testing.T) {
		for _, in := range []map[string]string{nil, {}} {
			out, err := ValidateClaims(in)
			if err != nil || out == nil || len(out) != 0 {
				t.Errorf("ValidateClaims(%v) = %v, %v", in, out, err)
			}
		}
	})
	t.Run("kept and trimmed", func(t *testing.T) {
		out, err := ValidateClaims(map[string]string{"project": "  p-1 ", "branch": "ticket/qits-1", "agent": "a@b.c+d:e"})
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"project": "p-1", "branch": "ticket/qits-1", "agent": "a@b.c+d:e"}
		if !reflect.DeepEqual(out, want) {
			t.Errorf("got %v", out)
		}
	})
	t.Run("every grantable name", func(t *testing.T) {
		in := map[string]string{}
		for _, n := range GrantableClaimNames {
			in[n] = "v-" + n
		}
		out, err := ValidateClaims(in)
		if err != nil || !reflect.DeepEqual(out, in) {
			t.Errorf("got %v, %v", out, err)
		}
	})
	refusals := []map[string]string{
		{"groups": "qits:admin"},
		{"sub": "prod-qits-ci"},
		{"context_kind": "x"},
		{"region": "eu"},
		{"project": ""},
		{"project": "   "},
		{"project": "*"},
		{"project": " * "},
		{"project": "a b"},
		{"project": "a\nb"},
		{"project": "a=b"},
		{"project": strings.Repeat("a", 257)},
	}
	for _, in := range refusals {
		_, err := ValidateClaims(in)
		var oe *OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_request" || oe.Status != 400 {
			t.Errorf("ValidateClaims(%v) err = %v", in, err)
		}
	}
	if _, err := ValidateClaims(map[string]string{"project": strings.Repeat("a", 256)}); err != nil {
		t.Errorf("256-char value refused: %v", err)
	}
	for _, n := range GrantableClaimNames {
		if _, err := ValidateClaims(map[string]string{n: "*"}); err == nil {
			t.Errorf("wildcard accepted for %s", n)
		}
	}
}

func TestFormatAndParseClaims(t *testing.T) {
	if FormatClaims(nil) != nil || FormatClaims(map[string]string{}) != nil {
		t.Error("empty claims must format to nil")
	}
	if FormatClaims(map[string]string{"region": "eu", "project": ""}) != nil {
		t.Error("only unknown/empty entries must format to nil")
	}
	got := FormatClaims(map[string]string{"branch": "main", "project": "p", "repository": "r", "entity": "e", "agent_id": "i", "agent": "a", "workspace": "w"})
	if got == nil || *got != "project=p\nworkspace=w\nbranch=main\nagent=a\nagent_id=i\nentity=e\nrepository=r" {
		t.Errorf("order wrong: %v", got)
	}
	stored := FormatClaims(map[string]string{"branch": "main", "project": "p"})
	if *stored != "project=p\nbranch=main" {
		t.Errorf("stored = %q", *stored)
	}
	if !reflect.DeepEqual(ParseClaims(stored), map[string]string{"project": "p", "branch": "main"}) {
		t.Error("round trip failed")
	}

	for _, raw := range []*string{nil, strp(""), strp("   "), strp("nonsense"), strp("=orphan"), strp("region=eu"),
		strp("project=*"), strp("project="), strp("project=a b"), strp("project=a\x00b")} {
		out := ParseClaims(raw)
		if out == nil || len(out) != 0 {
			t.Errorf("ParseClaims(%v) = %v, want empty non-nil", raw, out)
		}
	}
	// a bad line costs only that line
	out := ParseClaims(strp("project=p\nregion=eu\nbranch=*\nagent= a1 \nbogus"))
	if !reflect.DeepEqual(out, map[string]string{"project": "p", "agent": "a1"}) {
		t.Errorf("got %v", out)
	}
}

func TestValidateGitRefs(t *testing.T) {
	t.Run("nil stays nil, empty stays empty", func(t *testing.T) {
		if out, err := ValidateGitRefs(nil); out != nil || err != nil {
			t.Errorf("nil: %v %v", out, err)
		}
		out, err := ValidateGitRefs([]string{})
		if err != nil || out == nil || len(out) != 0 {
			t.Errorf("empty: %v %v", out, err)
		}
	})
	t.Run("order kept", func(t *testing.T) {
		in := []string{"refs/heads/feature/*", "refs/heads/epic/e-1", "refs/heads/*", "refs/heads/a-*", "refs/heads/feature*"}
		out, err := ValidateGitRefs(in)
		if err != nil || !reflect.DeepEqual(out, in) {
			t.Errorf("got %v %v", out, err)
		}
	})
	t.Run("limits", func(t *testing.T) {
		full := make([]string, MaxGitRefs)
		for i := range full {
			full[i] = "refs/heads/b" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + itoa(i)
		}
		if out, err := ValidateGitRefs(full); err != nil || len(out) != MaxGitRefs {
			t.Errorf("500 refused: %v", err)
		}
		if _, err := ValidateGitRefs(append(full, "refs/heads/one-more")); err == nil {
			t.Error("501 accepted")
		}
		longest := "refs/heads/" + strings.Repeat("a", MaxGitRefLength-len("refs/heads/"))
		if _, err := ValidateGitRefs([]string{longest}); err != nil {
			t.Errorf("255 refused: %v", err)
		}
		if _, err := ValidateGitRefs([]string{longest + "a"}); err == nil {
			t.Error("256 accepted")
		}
	})
	for _, bad := range [][]string{
		{""}, {"main"}, {"refs/tags/v1"}, {"heads/a"}, {"refs/heads/a*b"}, {"refs/heads/*/x"}, {"refs/heads/a\x01"},
		{"refs/heads/a\x7f"}, {"refs/heads/a", "refs/heads/a"}, {"refs/heads/a", "nope"},
	} {
		_, err := ValidateGitRefs(bad)
		var oe *OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_request" {
			t.Errorf("ValidateGitRefs(%q) err = %v", bad, err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestFormatAndParseGitRefs(t *testing.T) {
	if FormatGitRefs(nil) != nil || ParseGitRefs(nil) != nil {
		t.Error("nil must stay nil")
	}
	f := FormatGitRefs([]string{})
	if f == nil || *f != "" {
		t.Errorf("empty must format to empty string, got %v", f)
	}
	p := ParseGitRefs(strp(""))
	if p == nil || len(p) != 0 {
		t.Errorf("empty string must parse to empty non-nil, got %v", p)
	}
	refs := []string{"refs/heads/epic/e-1", "refs/heads/feature/f-1/*"}
	s := FormatGitRefs(refs)
	if *s != "refs/heads/epic/e-1\nrefs/heads/feature/f-1/*" {
		t.Errorf("format = %q", *s)
	}
	if !reflect.DeepEqual(ParseGitRefs(s), refs) {
		t.Error("round trip failed")
	}
	// fail closed: drop invalid and duplicate entries
	got := ParseGitRefs(strp("refs/heads/a\nbad\nrefs/heads/a\n\nrefs/heads/b*c\nrefs/heads/b"))
	if !reflect.DeepEqual(got, []string{"refs/heads/a", "refs/heads/b"}) {
		t.Errorf("got %v", got)
	}
	// cap at MaxGitRefs
	var lines []string
	for i := 0; i < MaxGitRefs+10; i++ {
		lines = append(lines, "refs/heads/r"+itoa(i))
	}
	if got := ParseGitRefs(strp(strings.Join(lines, "\n"))); len(got) != MaxGitRefs {
		t.Errorf("len = %d", len(got))
	}
}

func TestValidateRepoRead(t *testing.T) {
	const repo = "0a1B2c3d-0000-4000-8000-0123456789aB"
	good := map[string]string{"project": "p", "repository": repo}
	exp := func(v int64) *int64 { return &v }

	refs, err := ValidateRepoRead(good, nil, exp(3600), 86400)
	if err != nil || refs == nil || len(refs) != 0 {
		t.Fatalf("good: %v %v", refs, err)
	}
	if _, err := ValidateRepoRead(good, []string{}, exp(RepoReadMaxExpiresInSeconds), 86400); err != nil {
		t.Errorf("max expiry refused: %v", err)
	}
	if _, err := ValidateRepoRead(good, nil, exp(1), 86400); err != nil {
		t.Errorf("1s refused: %v", err)
	}

	bad := []struct {
		name   string
		claims map[string]string
		refs   []string
		exp    *int64
		max    int64
	}{
		{"no project", map[string]string{"repository": repo}, nil, exp(10), 86400},
		{"no repository", map[string]string{"project": "p"}, nil, exp(10), 86400},
		{"extra claim", map[string]string{"project": "p", "repository": repo, "branch": "b"}, nil, exp(10), 86400},
		{"nil claims", nil, nil, exp(10), 86400},
		{"repository not uuid", map[string]string{"project": "p", "repository": "my-repo"}, nil, exp(10), 86400},
		{"git refs", good, []string{"refs/heads/a"}, exp(10), 86400},
		{"no expiry", good, nil, nil, 86400},
		{"zero expiry", good, nil, exp(0), 86400},
		{"over 2h", good, nil, exp(RepoReadMaxExpiresInSeconds + 1), 86400},
		{"over server max", good, nil, exp(120), 60},
	}
	for _, c := range bad {
		_, err := ValidateRepoRead(c.claims, c.refs, c.exp, c.max)
		var oe *OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_request" {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
	_, err = ValidateRepoRead(good, nil, exp(120), 60)
	if err == nil || !strings.Contains(err.Error(), "1 to 60 seconds") {
		t.Errorf("limit not named: %v", err)
	}
}

func TestSanitizeDeviceLabel(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0":           "Mozilla/5.0",
		"":                      "unknown device",
		"   \t\n ":              "unknown device",
		"a\x00b\nc\x7fd\u0085e": "a b c d e",
		"  padded  ":            "padded",
		"\x01\x02":              "unknown device",
	}
	for in, want := range cases {
		if got := SanitizeDeviceLabel(in); got != want {
			t.Errorf("SanitizeDeviceLabel(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("é", MaxDeviceLabelLength+50)
	if got := SanitizeDeviceLabel(long); len([]rune(got)) != MaxDeviceLabelLength {
		t.Errorf("not truncated by rune: %d", len([]rune(got)))
	}
}

func TestHasISOControl(t *testing.T) {
	cases := map[string]bool{
		"": false, "plain": false, "tab\t": true, "nul\x00": true, "del\x7f": true, "c1\u0080": true,
		"c1\u009f": true, "nbsp ": false, "ünï": false, "line\nbreak": true,
	}
	for in, want := range cases {
		if got := HasISOControl(in); got != want {
			t.Errorf("HasISOControl(%q) = %v, want %v", in, got, want)
		}
	}
}

// GitRefsTest#theRefusalNamesTheIndexAndNotTheValue: the value is the caller's string and may hold
// anything, so a refusal names gitRefs[i] and the rule, never the entry itself (qits-4300).
func TestValidateGitRefsRefusalNamesTheIndexAndNotTheValue(t *testing.T) {
	long := "refs/heads/" + strings.Repeat("a", MaxGitRefLength)
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{[]string{"refs/heads/ok", "refs/tags/secret-looking-value"}, "gitRefs[1] must start with refs/heads/"},
		{[]string{"refs/heads/a*secret"}, "gitRefs[0] may hold * only as its last character"},
		{[]string{"refs/heads/ok", "refs/heads/secret\x01"}, "gitRefs[1] may not hold a control character"},
		{[]string{long}, "gitRefs[0] must be at most 255 characters"},
		{[]string{"refs/heads/secret", "refs/heads/secret"}, "gitRefs[1] repeats an earlier entry"},
	} {
		_, err := ValidateGitRefs(tc.in)
		var oe *OAuthError
		if !errors.As(err, &oe) || oe.Code != "invalid_request" || oe.Status != 400 {
			t.Fatalf("%q: want invalid_request 400, got %#v", tc.in, err)
		}
		if oe.Description != tc.want {
			t.Errorf("%q: description %q, want %q", tc.in, oe.Description, tc.want)
		}
		if strings.Contains(oe.Description, "secret") {
			t.Errorf("%q: description leaks the value: %q", tc.in, oe.Description)
		}
	}
}
