package main

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"qits.wohlben.eu/qits-idp-goservice/internal/config"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

const commandUsage = `usage: qits-idp-goservice                                      run the service
       qits-idp-goservice connect-device                       a link for a device and a new account, an admin
       qits-idp-goservice connect-device --user <username>     a link for a device of a user who can still sign in

connect-device runs in the container of the idp, on the server. README, "The first device, and the way back".
`

// command runs what the arguments name, and answers the exit code. Without arguments the service runs.
func command(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	username := flags.String("user", "", "")
	named := false
	if args[0] == "connect-device" {
		err := flags.Parse(args[1:])
		flags.Visit(func(*flag.Flag) { named = true })
		// An empty name is a slip, such as an unset variable, and must not make a new admin.
		if err == nil && flags.NArg() == 0 && (!named || strings.TrimSpace(*username) != "") {
			if err := connectDevice(ctx, strings.TrimSpace(*username), stdout, stderr, nil); err != nil {
				fmt.Fprintf(stderr, "connect-device: %v\n", err)
				return 1
			}
			return 0
		}
	}
	fmt.Fprint(stderr, commandUsage)
	return 2
}

// connectDevice is the way in for whoever has SSH to the server and nothing else (qits-5482): the first
// person of a new platform, and one who lost every device. It writes one token into the idp's database by
// the idp's own code, prints its link and ends. Whoever can run it owns that database anyway. The running
// service opens the public path for the token by itself, as for every other one.
//
// roots are the CAs of the public address, nil: those of the system.
func connectDevice(ctx context.Context, username string, stdout, stderr io.Writer, roots *x509.CertPool) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// No migration here: the service of this same container has done it.
	pool, err := db.OpenFromEnv(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	tokens := domain.NewRegisterTokens(pool)

	var mint domain.ConnectingMint
	what := "It connects one device and then makes a new account, an admin."
	if username == "" {
		mint, err = tokens.MintConnecting(ctx, domain.MintedOnServer, domain.MintedOnServerTTL)
	} else {
		what = "It connects one device of " + username + ", who then signs in as before."
		users := domain.NewUsers(pool, nil, slog.New(slog.DiscardHandler))
		account, found, uerr := users.ByUsername(ctx, username)
		if uerr != nil {
			return uerr
		}
		if !found {
			return noSuchUser(ctx, users, username)
		}
		mint, err = tokens.MintDevice(ctx, domain.MintedOnServer, domain.MintedOnServerTTL, account.UserID)
	}
	if err != nil {
		return err
	}

	door := &connect.Door{PublicOrigin: cfg.PublicOrigin, Roots: roots, Log: slog.New(slog.DiscardHandler)}
	private := cfg.CanonicalOrigin() + connect.PrivatePage + "#t=" + mint.Token
	fmt.Fprintf(stdout, "\nA link, good for one device until %s UTC.\n%s\nRun again, the command makes another link. An earlier one stays good until its own end.\n", mint.ExpiresAt.UTC().Format("15:04"), what)
	if public := door.PublicLink(mint.Key, mint.Token); public != "" {
		fmt.Fprintln(stderr, "Waiting until the public address answers, 45 seconds at most ...")
		if door.AwaitOther(ctx, mint.Key) {
			fmt.Fprintf(stdout, "\nOpen it on that device:\n\n  %s\n\nIf it does not open there, use the private page:\n", public)
		} else {
			fmt.Fprint(stdout, "\nThe public address does not answer. Use the private page:\n")
		}
	} else {
		fmt.Fprint(stdout, "\nThis platform has no public address. Use the private page:\n")
	}
	// The profile is below $HOME, since a passkey made in that browser is kept there and /tmp is not.
	fmt.Fprintf(stdout, `
  On a computer that is connected with "ssh -D 1080" to this server, while that connection is open:

  google-chrome --user-data-dir="$HOME/qits-connect" --proxy-server=socks5://127.0.0.1:1080 '%s'

  A passkey made there stays in ~/qits-connect: keep that folder.
  Any other browser: SOCKS v5 proxy 127.0.0.1, port 1080, with DNS through the proxy.
  To connect a phone, scan the code on that page with its WireGuard app.

`, private)
	if cli := connectDeviceCLIInfo(ctx, cfg, pool); len(cli) > 0 {
		fmt.Fprintln(stdout, "CLI download SHA-256:")
		for _, d := range cli {
			fmt.Fprintf(stdout, "  %s  %s  %s\n", d.Platform, d.Version, d.SHA256)
		}
		fmt.Fprintln(stdout)
	}
	return nil
}

// connectDeviceCLIInfo fetches the newest CLI SHA-256 hashes from qits-artifacts on a best-effort basis.
// It returns nil on any error so connect-device never fails when qits-artifacts is unavailable.
func connectDeviceCLIInfo(ctx context.Context, cfg config.Config, pool *db.Pool) []connect.CLIDownloadInfo {
	if cfg.ArtifactsURL == "" {
		return nil
	}
	discard := slog.New(slog.DiscardHandler)
	keys := domain.NewSigningKeys(pool, cfg, discard)
	if err := keys.EnsureLoaded(ctx); err != nil {
		return nil
	}
	serviceClients := domain.NewServiceClients(pool, cfg, discard)
	if err := serviceClients.Start(ctx); err != nil {
		return nil
	}
	selfClientID := cfg.SelfClientID
	if selfClientID == "" {
		selfClientID = cfg.Environment + "-qits-idp-goservice"
	}
	selfTokens := domain.NewSelfTokenSource(domain.NewTokenService(keys, serviceClients, cfg), selfClientID)
	return connect.NewArtifacts(cfg.ArtifactsURL, selfTokens, discard).CLIInfo(ctx)
}

// noSuchUser names those there are: whoever lost everything has no page to look them up.
func noSuchUser(ctx context.Context, users *domain.Users, username string) error {
	all, err := users.List(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errors.New("there is no user yet: leave --user out")
	}
	names := make([]string, len(all))
	for i, a := range all {
		names[i] = a.Username
	}
	return fmt.Errorf("no user %q. There are: %s", username, strings.Join(names, ", "))
}
