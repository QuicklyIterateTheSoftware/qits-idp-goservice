package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/httpx"
)

const (
	apkArtifact  = "qits-landing-kotlinapp"
	apkFilename  = "qits-landing-kotlinapp.apk"
	apkMediaType = "application/vnd.android.package-archive"
	cliMediaType = "application/octet-stream"

	artifactsHeaderTimeout = 15 * time.Second
	artifactsMetaTimeout   = 10 * time.Second
	cliInfoTimeout         = 3 * time.Second
	maxArtifactsMetaBytes  = 1 << 20
)

var (
	// ErrArtifactNotFound means qits-artifacts has no published version for an allowlisted file.
	ErrArtifactNotFound = errors.New("artifact not found")
	// ErrArtifactsUnavailable means qits-artifacts is unconfigured, unreachable, or answered with an error.
	ErrArtifactsUnavailable = errors.New("qits-artifacts unavailable")
)

// CLIVariant is one allowlisted CLI binary offered on /connect and /idp/join/.
// Neither the artifact name nor any version is ever taken from a request.
type CLIVariant struct {
	Platform string `json:"platform"`
	Label    string `json:"label"`
	Artifact string `json:"-"`
	Filename string `json:"-"`
}

// CLIVariants is the fixed in-code allowlist of CLI binaries served during an invitation (qits-6004).
// Adding a platform/architecture is a reviewed change here.
var CLIVariants = []CLIVariant{
	{Platform: "linux-amd64", Label: "Linux (amd64)", Artifact: "qits-platform-access-cli", Filename: "qits"},
}

// CLIVariantByPlatform returns the allowlisted CLI variant for platform, or false.
func CLIVariantByPlatform(platform string) (CLIVariant, bool) {
	for _, v := range CLIVariants {
		if v.Platform == platform {
			return v, true
		}
	}
	return CLIVariant{}, false
}

// RangeOptions carries optional HTTP Range and If-Range headers forwarded to qits-artifacts.
type RangeOptions struct {
	Range   string
	IfRange string
}

// APKSegment describes one fixed-size byte segment of the newest APK and its SHA-256 hex digest.
type APKSegment struct {
	Index  int    `json:"index"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
	SHA256 string `json:"sha256"`
}

// APKManifest is the segmented download metadata served on /connect/apk/manifest and /idp/join/apk/manifest.
type APKManifest struct {
	Version     string       `json:"version"`
	Size        int64        `json:"size"`
	SHA256      string       `json:"sha256"`
	ETag        string       `json:"etag"`
	SegmentSize int64        `json:"segmentSize"`
	Segments    []APKSegment `json:"segments"`
}

// Download is an open stream of one allowlisted file from qits-artifacts.
// The caller must close Body when it is non-nil.
type Download struct {
	Body          io.ReadCloser
	StatusCode    int // 0 is treated as 200 OK
	ContentType   string
	ContentLength int64 // -1 when unknown
	ContentRange  string
	AcceptRanges  string
	ETag          string
	SHA256        string
	Filename      string
}

// CLIDownloadInfo is the newest published version and SHA-256 of one allowlisted CLI variant.
type CLIDownloadInfo struct {
	Platform string
	Version  string
	SHA256   string
}

// Downloader fetches allowlisted onboarding files from qits-artifacts.
type Downloader interface {
	OpenAPK(ctx context.Context, method string, opts RangeOptions) (Download, error)
	APKManifest(ctx context.Context) (APKManifest, error)
	OpenCLI(ctx context.Context, method string, v CLIVariant) (Download, error)
	CLIInfo(ctx context.Context) []CLIDownloadInfo
}

// Artifacts is the internal client of qits-artifacts (qits-6004), called with qits-idp's selfTokens (qits:system).
type Artifacts struct {
	base string
	http *http.Client
	log  *slog.Logger
}

// NewArtifacts returns a client of base (https://registry.qits.<domain>).
// When base is empty, every call reports ErrArtifactsUnavailable (or nil from CLIInfo).
func NewArtifacts(base string, tokens httpx.TokenSource, log *slog.Logger) *Artifacts {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var baseRT http.RoundTripper
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr := dt.Clone()
		tr.ResponseHeaderTimeout = artifactsHeaderTimeout
		baseRT = tr
	}
	t := &httpx.Transport{Base: baseRT, Tokens: tokens}
	if u, err := url.Parse(base); err == nil && u.Scheme != "" && u.Host != "" {
		t.AllowedHosts = []string{u.Scheme + "://" + u.Host}
	}
	// No Client.Timeout: streaming a 30–60 MB APK over mobile data can take minutes.
	// Metadata calls bound themselves with context.WithTimeout; streaming relies on
	// ResponseHeaderTimeout and the request context.
	return &Artifacts{base: base, http: &http.Client{Transport: t}, log: log}
}

// Enabled reports whether this client is configured with a qits-artifacts base URL.
func (a *Artifacts) Enabled() bool {
	return a != nil && a.base != ""
}

// send is the single outbound HTTP call site in this client (tracked by contracts.Guard).
func (a *Artifacts) send(ctx context.Context, method, path, accept string, opts RangeOptions) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, nil)
	if err != nil {
		return nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if opts.Range != "" {
		req.Header.Set("Range", opts.Range)
	}
	if opts.IfRange != "" {
		req.Header.Set("If-Range", opts.IfRange)
	}
	return a.http.Do(req)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func sha256FromStrongETag(etag string) string {
	etag = strings.TrimSpace(etag)
	if len(etag) != 66 || etag[0] != '"' || etag[65] != '"' {
		return ""
	}
	inner := etag[1:65]
	if !isHexSHA256(inner) {
		return ""
	}
	return strings.ToLower(inner)
}

// OpenAPK opens the newest allowlisted Android APK (qits-landing-kotlinapp) for streaming.
func (a *Artifacts) OpenAPK(ctx context.Context, method string, opts RangeOptions) (Download, error) {
	return a.OpenAPKArtifact(ctx, method, apkArtifact, apkFilename, opts)
}

// OpenAPKArtifact opens GET or HEAD /artifacts/apk/<artifact>/latest without buffering the body.
// Supports optional HTTP Range / If-Range and handles 200, 206 Partial Content, and 416 Range Not Satisfiable.
func (a *Artifacts) OpenAPKArtifact(ctx context.Context, method, artifact, filename string, opts RangeOptions) (Download, error) {
	if !a.Enabled() {
		return Download{}, ErrArtifactsUnavailable
	}
	if method != http.MethodGet && method != http.MethodHead {
		return Download{}, fmt.Errorf("unsupported method %q", method)
	}
	res, err := a.send(ctx, method, "/artifacts/apk/"+url.PathEscape(artifact)+"/latest", "", opts)
	if err != nil {
		a.log.Warn("qits-artifacts APK request failed", "artifact", artifact, "method", method, "error", err)
		return Download{}, fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	if res.StatusCode == http.StatusNotFound {
		res.Body.Close()
		return Download{}, ErrArtifactNotFound
	}
	etag := strings.TrimSpace(res.Header.Get("ETag"))
	acceptRanges := strings.TrimSpace(res.Header.Get("Accept-Ranges"))
	contentRange := strings.TrimSpace(res.Header.Get("Content-Range"))
	if res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		res.Body.Close()
		return Download{
			StatusCode:   http.StatusRequestedRangeNotSatisfiable,
			ContentRange: contentRange,
			AcceptRanges: acceptRanges,
			ETag:         etag,
			SHA256:       sha256FromStrongETag(etag),
			Filename:     filename,
		}, nil
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusPartialContent {
		res.Body.Close()
		a.log.Warn("qits-artifacts APK request returned unexpected status", "artifact", artifact, "method", method, "status", res.StatusCode)
		return Download{}, fmt.Errorf("%w: status %d", ErrArtifactsUnavailable, res.StatusCode)
	}
	ct := strings.TrimSpace(res.Header.Get("Content-Type"))
	if ct == "" {
		ct = apkMediaType
	}
	return Download{
		Body:          res.Body,
		StatusCode:    res.StatusCode,
		ContentType:   ct,
		ContentLength: res.ContentLength,
		ContentRange:  contentRange,
		AcceptRanges:  acceptRanges,
		ETag:          etag,
		SHA256:        sha256FromStrongETag(etag),
		Filename:      filename,
	}, nil
}

// APKManifest fetches segmented download metadata for the newest allowlisted Android APK.
func (a *Artifacts) APKManifest(ctx context.Context) (APKManifest, error) {
	return a.APKManifestArtifact(ctx, apkArtifact)
}

// APKManifestArtifact fetches GET /artifacts/apk/<artifact>/latest.json and validates segment metadata.
func (a *Artifacts) APKManifestArtifact(ctx context.Context, artifact string) (APKManifest, error) {
	if !a.Enabled() {
		return APKManifest{}, ErrArtifactsUnavailable
	}
	metaCtx, cancel := context.WithTimeout(ctx, artifactsMetaTimeout)
	defer cancel()
	res, err := a.send(metaCtx, http.MethodGet, "/artifacts/apk/"+url.PathEscape(artifact)+"/latest.json", "application/json", RangeOptions{})
	if err != nil {
		a.log.Warn("qits-artifacts APK manifest request failed", "artifact", artifact, "error", err)
		return APKManifest{}, fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return APKManifest{}, ErrArtifactNotFound
	}
	if res.StatusCode != http.StatusOK {
		a.log.Warn("qits-artifacts APK manifest returned unexpected status", "artifact", artifact, "status", res.StatusCode)
		return APKManifest{}, fmt.Errorf("%w: status %d", ErrArtifactsUnavailable, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxArtifactsMetaBytes))
	if err != nil {
		return APKManifest{}, fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	var payload struct {
		Version     string       `json:"version"`
		SizeBytes   int64        `json:"sizeBytes"`
		SHA256      string       `json:"sha256"`
		SegmentSize int64        `json:"segmentSize"`
		Segments    []APKSegment `json:"segments"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return APKManifest{}, fmt.Errorf("%w: parse APK manifest: %w", ErrArtifactsUnavailable, err)
	}
	version := strings.TrimSpace(payload.Version)
	sha := strings.ToLower(strings.TrimSpace(payload.SHA256))
	if version == "" || payload.SizeBytes <= 0 || !isHexSHA256(sha) || payload.SegmentSize <= 0 || len(payload.Segments) == 0 {
		return APKManifest{}, fmt.Errorf("%w: APK manifest missing required segment metadata", ErrArtifactsUnavailable)
	}
	segments := make([]APKSegment, len(payload.Segments))
	var expectedOffset int64
	for i, seg := range payload.Segments {
		segSHA := strings.ToLower(strings.TrimSpace(seg.SHA256))
		if seg.Index != i || seg.Offset != expectedOffset || seg.Length <= 0 || !isHexSHA256(segSHA) {
			return APKManifest{}, fmt.Errorf("%w: APK manifest has invalid segment %d", ErrArtifactsUnavailable, i)
		}
		segments[i] = APKSegment{
			Index:  seg.Index,
			Offset: seg.Offset,
			Length: seg.Length,
			SHA256: segSHA,
		}
		expectedOffset += seg.Length
	}
	if expectedOffset != payload.SizeBytes {
		return APKManifest{}, fmt.Errorf("%w: APK manifest segments cover %d of %d bytes", ErrArtifactsUnavailable, expectedOffset, payload.SizeBytes)
	}
	return APKManifest{
		Version:     version,
		Size:        payload.SizeBytes,
		SHA256:      sha,
		ETag:        `"` + sha + `"`,
		SegmentSize: payload.SegmentSize,
		Segments:    segments,
	}, nil
}

// LatestDaemonVersion returns the newest version and lower-case hex SHA-256 of artifact from qits-artifacts.
func (a *Artifacts) LatestDaemonVersion(ctx context.Context, artifact string) (version, sha256 string, err error) {
	if !a.Enabled() {
		return "", "", ErrArtifactsUnavailable
	}
	res, err := a.send(ctx, http.MethodGet,
		"/artifacts/api/repositories/daemons/daemons/"+url.PathEscape(artifact)+"/versions", "application/json", RangeOptions{})
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return "", "", ErrArtifactNotFound
	}
	if res.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("%w: status %d", ErrArtifactsUnavailable, res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxArtifactsMetaBytes))
	if err != nil {
		return "", "", fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	var payload struct {
		Versions []struct {
			Version string `json:"version"`
			Digest  string `json:"digest"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", fmt.Errorf("%w: parse daemon versions: %w", ErrArtifactsUnavailable, err)
	}
	if len(payload.Versions) == 0 || payload.Versions[0].Version == "" {
		return "", "", ErrArtifactNotFound
	}
	sha := strings.TrimPrefix(strings.TrimSpace(payload.Versions[0].Digest), "sha256:")
	return payload.Versions[0].Version, sha, nil
}

// OpenDaemonArtifact opens GET or HEAD /artifacts/daemons/<artifact>/<version> without buffering the body.
func (a *Artifacts) OpenDaemonArtifact(ctx context.Context, method, artifact, version, filename string) (Download, error) {
	if !a.Enabled() {
		return Download{}, ErrArtifactsUnavailable
	}
	if method != http.MethodGet && method != http.MethodHead {
		return Download{}, fmt.Errorf("unsupported method %q", method)
	}
	res, err := a.send(ctx, method,
		"/artifacts/daemons/"+url.PathEscape(artifact)+"/"+url.PathEscape(version), "", RangeOptions{})
	if err != nil {
		a.log.Warn("qits-artifacts daemon request failed", "artifact", artifact, "version", version, "method", method, "error", err)
		return Download{}, fmt.Errorf("%w: %w", ErrArtifactsUnavailable, err)
	}
	if res.StatusCode == http.StatusNotFound {
		res.Body.Close()
		return Download{}, ErrArtifactNotFound
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		a.log.Warn("qits-artifacts daemon request returned unexpected status", "artifact", artifact, "version", version, "method", method, "status", res.StatusCode)
		return Download{}, fmt.Errorf("%w: status %d", ErrArtifactsUnavailable, res.StatusCode)
	}
	ct := strings.TrimSpace(res.Header.Get("Content-Type"))
	if ct == "" {
		ct = cliMediaType
	}
	return Download{
		Body:          res.Body,
		ContentType:   ct,
		ContentLength: res.ContentLength,
		Filename:      filename,
	}, nil
}

// OpenCLI resolves the newest published version of the allowlisted CLI variant and opens it for streaming.
func (a *Artifacts) OpenCLI(ctx context.Context, method string, v CLIVariant) (Download, error) {
	metaCtx, cancel := context.WithTimeout(ctx, artifactsMetaTimeout)
	defer cancel()
	version, _, err := a.LatestDaemonVersion(metaCtx, v.Artifact)
	if err != nil {
		if !errors.Is(err, ErrArtifactNotFound) {
			a.log.Warn("qits-artifacts daemon version lookup failed", "artifact", v.Artifact, "error", err)
		}
		return Download{}, err
	}
	return a.OpenDaemonArtifact(ctx, method, v.Artifact, version, v.Filename)
}

// CLIInfo performs a best-effort lookup of the newest version and SHA-256 for each allowlisted CLI variant.
// Bounded to cliInfoTimeout so unreachable qits-artifacts never fails or significantly delays invitation minting.
func (a *Artifacts) CLIInfo(ctx context.Context) []CLIDownloadInfo {
	if !a.Enabled() {
		return nil
	}
	tctx, cancel := context.WithTimeout(ctx, cliInfoTimeout)
	defer cancel()
	var out []CLIDownloadInfo
	for _, v := range CLIVariants {
		version, sha, err := a.LatestDaemonVersion(tctx, v.Artifact)
		if err != nil {
			a.log.Debug("skipping CLI SHA-256 lookup for invitation", "platform", v.Platform, "artifact", v.Artifact, "error", err)
			continue
		}
		if version == "" || sha == "" {
			continue
		}
		out = append(out, CLIDownloadInfo{
			Platform: v.Platform,
			Version:  version,
			SHA256:   sha,
		})
	}
	return out
}
