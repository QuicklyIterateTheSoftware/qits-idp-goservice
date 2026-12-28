package crypto

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

const (
	PlatformAudience     = "qits-platform"
	RoleSystem           = "qits:system"
	RoleAdmin            = "qits:admin"
	RoleAgent            = "qits:agent"
	RoleAdminAgent       = "qits:admin-agent"
	RoleDesk             = "qits:desk"
	RoleDeskAdmin        = "qits:desk-admin"
	RoleCIRun            = "qits:ci-run"
	RoleTargetRunner     = "qits:target-runner"
	RoleTargetRunnerReg  = "qits:target-runner-registration"
	RoleGitExternal      = "qits:git:external"
	RoleGitRead          = "qits:git:read"
	SelfRolePrefix       = "clients/"
	DynamicClientPrefix  = "dyn-"
	TokenSubjectPrefix   = "tok-"
	PersonGitRefPattern  = "refs/heads/external/*"
	GitRefPrefix         = "refs/heads/"
	MaxGitRefs           = 500
	MaxGitRefLength      = 255
	MaxContextIDLength   = 256
	MaxSlugLength        = 24
	MaxDeviceLabelLength = 200
)

// RoleAdminAgentCommissioner is in the own token of qits-workspaces' service client, and in no other one
// (qits-5597): who has it may commission admin agents.
const RoleAdminAgentCommissioner = "qits:admin-agent-commissioner"

// ContextKindRepoRead is a token that may read one repository and do
// nothing else (qits-3509). Its only role is RoleGitRead, which the githost
// admits on info/refs and upload-pack of the repository the token's project
// and repository claims name, and which no other door admits; it states exactly
// the project and repository claims, it pushes nothing, and it always ends,
// at most RepoReadMaxExpiresInSeconds after it is commissioned. A release
// checkout fetches with one.
const ContextKindRepoRead = "repo-read"

// RepoReadMaxExpiresInSeconds is the longest a repo-read token lives (2 h).
const RepoReadMaxExpiresInSeconds int64 = 7200

var reRepositoryID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ValidateRepoRead checks what a repo-read commission must state on top of
// the checks every commission gets (claims already validated): exactly the
// project and repository claims, the repository a githost repositoryId (a
// UUID); no git ref (it pushes nothing, so the answer is the empty list);
// and an expiresIn of at most RepoReadMaxExpiresInSeconds (and maxExpiresIn).
func ValidateRepoRead(claims map[string]string, gitRefs []string, expiresIn *int64, maxExpiresIn int64) ([]string, error) {
	if claims["project"] == "" || claims["repository"] == "" || len(claims) != 2 {
		return nil, InvalidRequest("a repo-read token states exactly the project and repository claims")
	}
	if !reRepositoryID.MatchString(claims["repository"]) {
		return nil, InvalidRequest("a repo-read token's repository claim is a repository id")
	}
	if len(gitRefs) > 0 {
		return nil, InvalidRequest("a repo-read token pushes nothing: gitRefs must be empty")
	}
	limit := min(RepoReadMaxExpiresInSeconds, maxExpiresIn)
	if expiresIn == nil || *expiresIn < 1 || *expiresIn > limit {
		return nil, InvalidRequest(fmt.Sprintf("a repo-read token needs an expiresIn of 1 to %d seconds", limit))
	}
	return []string{}, nil
}

// GrantableClaimNames is the exact ordered list of claims a commission may state.
// None of them gives a role: the contextKind alone does. agent means "a
// workspace agent" to the services that read it; agent_id (qits-5274) is the
// UUID of any agent, for display and links only.
var GrantableClaimNames = []string{
	"project",
	"workspace",
	"branch",
	"agent",
	"agent_id",
	"entity",
	"repository",
}

// ServiceProjectClaim names the project, by its slug, that the service of a
// service client belongs to (qits-5401). Services decide by it, so it is in
// neither GrantableClaimNames nor ExchangedClaimNames: only a service's own
// token has it.
const ServiceProjectClaim = "service_project"

// PeerIDClaim names the phone, by its id in qits-network-access and at the nodes, in an access token of the qits app
// (qits-5348). The token outlives the removal of the phone by minutes, so the services that take devices refuse any other
// one with it. A token exchange keeps it: who acts for the phone is held to the same. Nobody can commission it.
const PeerIDClaim = "peer_id"

// ExchangedClaimNames are the only claims copied during RFC 8693 token exchange.
var ExchangedClaimNames = []string{
	"sub",
	"groups",
	"project",
	"workspace",
	"branch",
	"agent",
	"agent_id",
	"entity",
	"repository",
	"context_kind",
	"context_id",
	"credential_type",
	PeerIDClaim,
	"git_refs",
}

var (
	grantableSet        = toSet(GrantableClaimNames)
	reServiceClientID   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,127}$`)
	reContextKind       = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	reFixedSubjectCtxID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}-[a-z][a-z0-9-]{0,31}$`)
	reClaimValue        = regexp.MustCompile(`^[A-Za-z0-9._:@/+-]{1,256}$`)
	reProjectSlug       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$`) // qits-projects' own rule
	reLoggableClientID  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	reCodeChallenge     = regexp.MustCompile(`^[A-Za-z0-9_-]{43,128}$`)
	reCodeVerifier      = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)
)

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// ValidServiceClientID checks the service client ID syntax (caller must also reject public client IDs).
func ValidServiceClientID(id string) bool {
	if !reServiceClientID.MatchString(id) {
		return false
	}
	return !strings.HasPrefix(id, DynamicClientPrefix)
}

// ValidContextKind checks contextKind syntax.
func ValidContextKind(kind string) bool {
	return reContextKind.MatchString(kind)
}

// ValidFixedSubjectContextID checks contextId syntax for fixed-subject kinds like project-agent.
func ValidFixedSubjectContextID(id string) bool {
	return reFixedSubjectCtxID.MatchString(id)
}

// ValidCodeChallenge checks PKCE S256 code_challenge syntax.
func ValidCodeChallenge(s string) bool {
	return reCodeChallenge.MatchString(s)
}

// ValidCodeVerifier checks PKCE S256 code_verifier syntax.
func ValidCodeVerifier(s string) bool {
	return reCodeVerifier.MatchString(s)
}

// LoggableClientID sanitizes an untrusted clientId for logs.
func LoggableClientID(id string) string {
	if reLoggableClientID.MatchString(id) {
		return id
	}
	return "<malformed>"
}

// CommissionRoles returns the fixed roles granted for a contextKind (without clients/<id>).
func CommissionRoles(contextKind string) []string {
	switch contextKind {
	case "workspace", "agent-container", "refinement", "desk-session", "named-agent", "project-agent", "node-mirror":
		return []string{RoleAgent}
	case "workspace-admin":
		return []string{RoleAgent, RoleAdminAgent}
	case "desk-delivery":
		return []string{RoleAgent, RoleDesk, RoleDeskAdmin}
	case "ci-run", "bootstrap-publish":
		return []string{RoleCIRun}
	case ContextKindRepoRead:
		return []string{RoleGitRead}
	case "target-runner":
		return []string{RoleTargetRunner}
	case "target-runner-registration":
		return []string{RoleTargetRunnerReg}
	default:
		return nil
	}
}

// Slug matches Java DynamicClients.slug(contextId).
func Slug(raw string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(raw) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= MaxSlugLength {
			break
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > MaxSlugLength {
		out = strings.TrimRight(out[:MaxSlugLength], "-")
	}
	if out == "" {
		return "x"
	}
	return out
}

// ValidateClaims validates and canonicalizes commissioned claims (returns empty map if nil/empty).
func ValidateClaims(in map[string]string) (map[string]string, error) {
	out := make(map[string]string)
	if len(in) == 0 {
		return out, nil
	}
	for k, v := range in {
		if !grantableSet[k] {
			return nil, InvalidRequest(fmt.Sprintf("claim %q is not grantable", k))
		}
		v = strings.TrimSpace(v)
		if v == "" || v == "*" || !reClaimValue.MatchString(v) {
			return nil, InvalidRequest(fmt.Sprintf("invalid value for claim %q", k))
		}
		out[k] = v
	}
	return out, nil
}

// FormatClaims serializes claims in GrantableClaimNames order, returning nil when empty.
func FormatClaims(claims map[string]string) *string {
	if len(claims) == 0 {
		return nil
	}
	var lines []string
	for _, name := range GrantableClaimNames {
		if val, ok := claims[name]; ok && val != "" {
			lines = append(lines, name+"="+val)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	s := strings.Join(lines, "\n")
	return &s
}

// ParseClaims parses the DB claims text column fail-closed into a map.
func ParseClaims(raw *string) map[string]string {
	out := make(map[string]string)
	if raw == nil || *raw == "" {
		return out
	}
	for _, line := range strings.Split(*raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !grantableSet[k] {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" || v == "*" || !reClaimValue.MatchString(v) {
			continue
		}
		out[k] = v
	}
	return out
}

// ValidateGitRefs validates a stated gitRefs slice (nil stays nil; empty slice stays non-nil []).
// A refusal names the index of the bad entry, never its value: the value is the caller's string
// and may hold anything.
func ValidateGitRefs(in []string) ([]string, error) {
	if in == nil {
		return nil, nil
	}
	if len(in) > MaxGitRefs {
		return nil, InvalidRequest(fmt.Sprintf("gitRefs may hold at most %d entries", MaxGitRefs))
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for i, entry := range in {
		if problem := gitRefProblem(entry); problem != "" {
			return nil, InvalidRequest(fmt.Sprintf("gitRefs[%d] %s", i, problem))
		}
		if seen[entry] {
			return nil, InvalidRequest(fmt.Sprintf("gitRefs[%d] repeats an earlier entry", i))
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out, nil
}

func validGitRefEntry(entry string) bool { return gitRefProblem(entry) == "" }

// gitRefProblem says what is wrong with one entry, or "" when nothing is.
func gitRefProblem(entry string) string {
	if len(entry) > MaxGitRefLength {
		return fmt.Sprintf("must be at most %d characters", MaxGitRefLength)
	}
	for i := 0; i < len(entry); i++ {
		if c := entry[i]; c < 0x20 || c == 0x7f {
			return "may not hold a control character"
		}
	}
	if !strings.HasPrefix(entry, GitRefPrefix) {
		return "must start with " + GitRefPrefix
	}
	if star := strings.IndexByte(entry, '*'); star >= 0 && star != len(entry)-1 {
		return "may hold * only as its last character"
	}
	return ""
}

// FormatGitRefs preserves the NULL vs "" distinction (nil -> nil; [] -> &"").
func FormatGitRefs(refs []string) *string {
	if refs == nil {
		return nil
	}
	s := strings.Join(refs, "\n")
	return &s
}

// ParseGitRefs preserves the NULL vs "" distinction (nil -> nil; "" -> []string{}).
func ParseGitRefs(raw *string) []string {
	if raw == nil {
		return nil
	}
	if *raw == "" {
		return []string{}
	}
	parts := strings.Split(*raw, "\n")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, entry := range parts {
		if len(out) >= MaxGitRefs {
			break
		}
		if !validGitRefEntry(entry) || seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

// SanitizeDeviceLabel cleans a User-Agent into a safe remembered-device label.
func SanitizeDeviceLabel(userAgent string) string {
	var b strings.Builder
	for _, r := range userAgent {
		if (r >= 0x00 && r <= 0x1f) || (r >= 0x7f && r <= 0x9f) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return "unknown device"
	}
	runes := []rune(s)
	if len(runes) > MaxDeviceLabelLength {
		s = string(runes[:MaxDeviceLabelLength])
	}
	return s
}

// HasISOControl reports whether s contains any ISO control character (U+0000..U+001F, U+007F..U+009F).
func HasISOControl(s string) bool {
	for _, r := range s {
		if (r >= 0x00 && r <= 0x1f) || (r >= 0x7f && r <= 0x9f) {
			return true
		}
	}
	return false
}

// ValidateProjectSlug refuses what is no project's slug. An id has the form of one, and is refused too.
func ValidateProjectSlug(project string) error {
	if !reProjectSlug.MatchString(project) {
		return InvalidRequest("project must be the slug of a project")
	}
	if _, err := uuid.Parse(project); err == nil {
		return InvalidRequest("project must be the slug of a project, not its id")
	}
	return nil
}
