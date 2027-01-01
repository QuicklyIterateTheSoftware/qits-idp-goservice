package contracts_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"testing"

	artifactsgoldenmasters "qits.wohlben.eu/qits-artifacts-goservice-golden-masters"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

const artifactsClient = "internal/connect.Artifacts.send"

// artifactsPact is what qits-idp asks of qits-artifacts when serving onboarding
// downloads (/connect and /idp/join/) and looking up CLI SHA-256 hashes (qits-6004).
func artifactsPact(t *testing.T) contracts.ConsumerPact {
	gm := contracts.MustReadGoldenMasters(t, artifactsgoldenmasters.FS, "qits-artifacts-goservice")
	client := func(base string) *connect.Artifacts {
		return connect.NewArtifacts(base, nil, slog.New(slog.DiscardHandler))
	}
	apkTrigger := contracts.OnCall("connect page APK download")
	cliTrigger := contracts.OnCall("connect page CLI download")
	return gm.Pact(t, "qits-idp-goservice", nil,
		contracts.GoldenRow{
			Trigger:     apkTrigger,
			State:       "an apk with two versions",
			OperationID: "getApkLatest",
			Client:      artifactsClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				dl, err := client(base).OpenAPKArtifact(ctx, http.MethodGet, op.Params["apk"], "qits-landing-kotlinapp.apk", connect.RangeOptions{})
				if err != nil {
					return err
				}
				defer dl.Body.Close()
				_, err = io.Copy(io.Discard, dl.Body)
				return err
			},
		},
		contracts.GoldenRow{
			Trigger:     apkTrigger,
			State:       "an apk with two versions",
			OperationID: "headApkLatest",
			Client:      artifactsClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				dl, err := client(base).OpenAPKArtifact(ctx, http.MethodHead, op.Params["apk"], "qits-landing-kotlinapp.apk", connect.RangeOptions{})
				if err != nil {
					return err
				}
				defer dl.Body.Close()
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     apkTrigger,
			State:       "an apk with two versions",
			OperationID: "getApkLatestJson",
			Client:      artifactsClient,
			Consumes: []string{
				"version",
				"sizeBytes",
				"sha256",
				"segmentSize",
				"segments[*].index",
				"segments[*].offset",
				"segments[*].length",
				"segments[*].sha256",
			},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				m, err := client(base).APKManifestArtifact(ctx, op.Params["apk"])
				if err != nil {
					return err
				}
				if m.Version == "" || m.Size <= 0 || m.SHA256 == "" || m.ETag == "" || m.SegmentSize <= 0 || len(m.Segments) == 0 {
					return fmt.Errorf("expected complete APK manifest, got %+v", m)
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     contracts.OnOperation("mintRegisterToken"),
			State:       "a daemon with two versions",
			OperationID: "listDaemonVersions",
			Client:      artifactsClient,
			Consumes:    []string{"versions[*].version", "versions[*].digest"},
			AnyLength:   []string{"versions"},
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				version, sha, err := client(base).LatestDaemonVersion(ctx, op.Params["daemon"])
				if err != nil {
					return err
				}
				if version == "" || sha == "" {
					return fmt.Errorf("expected version and sha256, got %q %q", version, sha)
				}
				return nil
			},
		},
		contracts.GoldenRow{
			Trigger:     cliTrigger,
			State:       "a daemon with two versions",
			OperationID: "getDaemon",
			Client:      artifactsClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				dl, err := client(base).OpenDaemonArtifact(ctx, http.MethodGet, op.Params["daemon"], op.Params["version"], "qits")
				if err != nil {
					return err
				}
				defer dl.Body.Close()
				_, err = io.Copy(io.Discard, dl.Body)
				return err
			},
		},
		contracts.GoldenRow{
			Trigger:     cliTrigger,
			State:       "a daemon with two versions",
			OperationID: "headDaemon",
			Client:      artifactsClient,
			Call: func(ctx context.Context, base string, op contracts.Operation) error {
				dl, err := client(base).OpenDaemonArtifact(ctx, http.MethodHead, op.Params["daemon"], op.Params["version"], "qits")
				if err != nil {
					return err
				}
				defer dl.Body.Close()
				return nil
			},
		},
	)
}
