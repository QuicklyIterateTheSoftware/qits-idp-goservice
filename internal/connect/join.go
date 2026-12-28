package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

// Tokens is what a join needs of the register tokens (domain.RegisterTokens).
type Tokens interface {
	BindDevice(ctx context.Context, token, publicKey, name string) (domain.Binding, error)
	MarkJoined(ctx context.Context, id uuid.UUID, publicKey string) error
}

// Service connects the device that holds a token. Nothing is held while it waits for the network, no
// transaction and no connection: the network asks the idp for names, and people sign in meanwhile.
type Service struct {
	tokens  Tokens
	network Network
	origin  string // of the private pages, https://idp.qits.<domain>
	log     *slog.Logger
	db      chan struct{} // of the pool's connections, how many joins may use at a time
}

func NewService(tokens Tokens, network Network, privateOrigin string, log *slog.Logger) *Service {
	return &Service{tokens: tokens, network: network, origin: privateOrigin, log: log, db: make(chan struct{}, 2)}
}

// Refusal is an answer that is no connection.
type Refusal struct {
	Status        int
	Code, Message string
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Message }

var (
	// refusedToken is one answer for all: whoever tries tokens learns nothing from it.
	refusedToken = &Refusal{http.StatusForbidden, "token-refused", "The token was refused: it is unknown, used, expired or revoked. Ask for a new one."}
	otherDevice  = &Refusal{http.StatusConflict, "used-by-another-device", "Another device used this link. If it was not you, tell an admin now."}
	nameTaken    = &Refusal{http.StatusConflict, "name-taken", "You have a device of this name already. Choose another name."}
	removed      = &Refusal{http.StatusConflict, "revoked", "This device was removed from the network. Ask for a new token."}
	tooMany      = &Refusal{http.StatusConflict, "too-many-devices", "You have as many devices as one person can have. Remove one, then try again; the token is still good."}
	// noEntrance is a 400, as that is the one status whose message the qits app shows as it is.
	noEntrance = &Refusal{http.StatusBadRequest, "no-entrance", "No new device can connect now: the platform's entrance for devices is closed. Ask an admin to open it (qits devices entrance), then try again with the same link while it is good."}
	tryAgain   = &Refusal{http.StatusServiceUnavailable, "try-again", "The platform cannot do this right now. Try again in a few seconds; the token is still good."}
)

func badRequest(message string) error {
	return &Refusal{http.StatusBadRequest, "bad-request", message}
}

var deviceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// managedClient is the client that keeps its tunnel's config current.
const managedClient = "qits-app"

// storeTimeout bounds one step at the database, the wait for a turn included.
const storeTimeout = 5 * time.Second

// Redeem connects the device. It goes on when the caller leaves: the device asks again.
func (s *Service) Redeem(ctx context.Context, req apigen.JoinRequest) (apigen.JoinAnswer, error) {
	ctx = context.WithoutCancel(ctx)
	if err := check(req); err != nil {
		return apigen.JoinAnswer{}, err
	}
	var bound domain.Binding
	if err := s.stored(ctx, func(ctx context.Context) (err error) {
		bound, err = s.tokens.BindDevice(ctx, req.Token, req.PublicKey, req.Name)
		return err
	}); err != nil {
		return apigen.JoinAnswer{}, s.refusal("a token could not be read", err)
	}

	connecting, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	connection, err := s.network.Connect(connecting, Device{
		Owner: bound.User, Name: req.Name, PublicKey: req.PublicKey, Managed: req.Client == managedClient,
	})
	if err != nil {
		return apigen.JoinAnswer{}, s.refusal("a device could not be connected", err)
	}
	if err := s.stored(ctx, func(ctx context.Context) error {
		return s.tokens.MarkJoined(ctx, bound.ID, req.PublicKey)
	}); err != nil {
		return apigen.JoinAnswer{}, s.refusal("a join could not be recorded", err)
	}

	next := apigen.NextStep{Step: apigen.NextStepStepRegister, URL: s.origin + "/idp/register"}
	if bound.Purpose == apigen.RegisterTokenPurposeDevice {
		next = apigen.NextStep{Step: apigen.NextStepStepSignIn, URL: s.origin + "/idp/"}
	}
	return apigen.JoinAnswer{Connection: connection, Next: next}, nil
}

func check(req apigen.JoinRequest) error {
	if _, ok := downloadkey.FromToken(req.Token, domain.ConnectingTokenPrefix); !ok || len(req.Token) > 256 {
		return badRequest("That is no token for a device: it starts with " + domain.ConnectingTokenPrefix + ".")
	}
	// Only the spelling that encodes to itself: base64 has four for the same 32 bytes, and the token
	// and the network compare the text.
	raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != req.PublicKey {
		return badRequest("publicKey has to be a WireGuard public key: 32 bytes as base64.")
	}
	if !deviceName.MatchString(req.Name) {
		return badRequest("name has to be lower-case letters, digits and inner dashes, at most 63.")
	}
	if req.Client != "" && req.Client != managedClient {
		return badRequest("client is " + managedClient + " or absent.")
	}
	return nil
}

// stored takes a turn at the database for step.
func (s *Service) stored(ctx context.Context, step func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	select {
	case s.db <- struct{}{}:
		defer func() { <-s.db }()
		return step(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refusal is the answer to err. What is no refusal is logged, and the device asks again.
func (s *Service) refusal(what string, err error) error {
	switch {
	case errors.Is(err, domain.ErrTokenRefused):
		return refusedToken
	case errors.Is(err, ErrRefused): // the key is of a device of somebody else, which the caller must not learn
		s.log.Warn("the network does not take the device of a right token", "error", err)
		return refusedToken
	case errors.Is(err, domain.ErrAnotherDevice):
		return otherDevice
	case errors.Is(err, ErrNameTaken):
		return nameTaken
	case errors.Is(err, ErrRevoked):
		return removed
	case errors.Is(err, ErrTooMany):
		return tooMany
	case errors.Is(err, ErrNoEntrance):
		s.log.Warn("a device with a right token could not be connected", "error", err)
		return noEntrance
	}
	s.log.Error(what+"; the device was told to try again", "error", err)
	return tryAgain
}
