package connect

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/downloadkey"
)

// Tokens is what a join needs of the register tokens (domain.RegisterTokens).
type Tokens interface {
	CheckDevice(ctx context.Context, token, publicKey string) (domain.Binding, error)
	CountRefusal(ctx context.Context, id uuid.UUID) (int, error)
	BindDevice(ctx context.Context, token, publicKey, name string) (domain.Binding, error)
	MarkJoined(ctx context.Context, id uuid.UUID, publicKey string) error
}

// Placer says which network a device connects to (Networks). It makes nothing.
type Placer interface {
	Place(ctx context.Context, d Device) (Network, error)
}

// Service connects the device that holds a token. Nothing is held while it waits for the network, no
// transaction and no connection: the network asks the idp for names, and people sign in meanwhile.
type Service struct {
	tokens Tokens
	placer Placer
	origin string // of the private pages, https://idp.qits.<domain>
	log    *slog.Logger
	db     chan struct{} // of the pool's connections, how many joins may use at a time
}

func NewService(tokens Tokens, placer Placer, privateOrigin string, log *slog.Logger) *Service {
	return &Service{tokens: tokens, placer: placer, origin: privateOrigin, log: log, db: make(chan struct{}, 2)}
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
	nameTaken    = &Refusal{http.StatusConflict, "name-taken", "You have a device of this name already. Choose another name, or remove that one on the Network access page first."}
	// nameUnused and noEntrance are a 400, as that is the one status whose message the qits app shows as it is.
	nameUnused = &Refusal{http.StatusBadRequest, "name-unused", "You have a device of this name that never connected, perhaps from an earlier try. If that was this phone, take the link of that try, which works for 15 minutes. Otherwise remove the device on the Network access page first, or choose another name."}
	removed    = &Refusal{http.StatusConflict, "revoked", "This device was removed from the network. Ask for a new token."}
	tooMany    = &Refusal{http.StatusConflict, "too-many-devices", "You have as many devices as one person can have. Remove one, then try again; the token is still good."}
	noEntrance = &Refusal{http.StatusBadRequest, "no-entrance", "No new device can connect now: the platform's entrance for devices is off or not ready. Ask an admin to look at it (qits devices entrance show), then try again with the same link while it is good."}
	tryAgain   = &Refusal{http.StatusServiceUnavailable, "try-again", "The platform cannot do this right now. Try again in a few seconds; the token is still good."}
)

func badRequest(message string) error {
	return &Refusal{http.StatusBadRequest, "bad-request", message}
}

var deviceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// managedClient is the client that keeps its tunnel's config current.
const managedClient = "qits-app"

// maxRefusals is how often a token may be refused for a name or a closed entrance. Such a refusal leaves the link good for
// every device, and without a limit its holder could try out the names of the person's devices.
const maxRefusals = 20

// storeTimeout bounds one step at the database, the wait for a turn included.
const storeTimeout = 5 * time.Second

// Redeem connects the device. It goes on when the caller leaves: the device asks again.
func (s *Service) Redeem(ctx context.Context, req apigen.JoinRequest) (apigen.JoinAnswer, error) {
	ctx = context.WithoutCancel(ctx)
	if err := check(req); err != nil {
		return apigen.JoinAnswer{}, err
	}
	// The token first, so that nobody without a right one learns more. Then the network, and only then the token is the
	// device's: a link that no device can use now stays good for every one. Of two that ask at once BindDevice takes one.
	var bound domain.Binding
	if err := s.stored(ctx, func(ctx context.Context) (err error) {
		bound, err = s.tokens.CheckDevice(ctx, req.Token, req.PublicKey)
		return err
	}); err != nil {
		return apigen.JoinAnswer{}, s.refusal("a token could not be read", err)
	}
	if bound.Refusals >= maxRefusals && !bound.Joined {
		return apigen.JoinAnswer{}, refusedToken
	}
	connecting, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	device := Device{Owner: bound.User, Name: req.Name, PublicKey: req.PublicKey, Managed: req.Client == managedClient, Asked: bound.Asked, Joined: bound.Joined}
	network, err := s.placer.Place(connecting, device)
	if err != nil {
		return apigen.JoinAnswer{}, s.counted(ctx, bound, s.refusal("no network could be found for a device", err))
	}
	if err := s.stored(ctx, func(ctx context.Context) (err error) {
		_, err = s.tokens.BindDevice(ctx, req.Token, req.PublicKey, req.Name)
		return err
	}); err != nil {
		return apigen.JoinAnswer{}, s.refusal("a token could not be read", err)
	}

	connection, err := network.Connect(connecting, device)
	if err != nil {
		return apigen.JoinAnswer{}, s.counted(ctx, bound, s.refusal("a device could not be connected", err))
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

// counted is refusal, unless the token had too many of its kind: then it is refused as one that ended, and the person asks
// for a new one. A device that joined already learns nothing new, so nothing is counted.
func (s *Service) counted(ctx context.Context, bound domain.Binding, refusal error) error {
	if bound.Joined || !slices.Contains([]error{nameTaken, nameUnused, noEntrance}, refusal) {
		return refusal
	}
	n := 0
	if err := s.stored(ctx, func(ctx context.Context) (err error) {
		n, err = s.tokens.CountRefusal(ctx, bound.ID)
		return err
	}); err != nil {
		return s.refusal("a refusal could not be counted", err)
	}
	if n == maxRefusals {
		s.log.Warn("a register token was refused too often for a name or a closed entrance; no new device can use it any more", "token", bound.ID, "user", bound.User, "refusals", n)
	}
	if n > maxRefusals { // others asked at the same time
		return refusedToken
	}
	return refusal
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
	case errors.Is(err, ErrNameUnused):
		return nameUnused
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
