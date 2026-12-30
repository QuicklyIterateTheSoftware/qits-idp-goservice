package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	"qits.wohlben.eu/qits-idp-goservice/internal/connect"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
)

// ConnectDevice is the private side of the join: the token in the body is the credential.
func (h *Handler) ConnectDevice(w http.ResponseWriter, r *http.Request) { h.Join.Redeem(w, r) }

func registerTokenTTL(raw string) (time.Duration, error) {
	if raw == "" {
		return domain.RegisterTokenTTL, nil
	}
	ttl, err := time.ParseDuration(raw)
	if err != nil {
		return 0, idpcrypto.InvalidRequest("ttl must be a duration such as 24h or 90m")
	}
	return ttl, nil
}

// links are where a new token's page is. It waits until the public one answers, or 15 s.
func (h *Handler) links(ctx context.Context, m domain.ConnectingMint) (private, public string, open bool) {
	open = h.Door.Await(ctx, m.Key)
	return h.Cfg.CanonicalOrigin() + connect.PrivatePage + "#t=" + m.Token, h.Door.PublicLink(m.Key, m.Token), open
}

// registerTokens mint for the caller: for the person of an agent, and for the phone whose app asks.
func (h *Handler) registerTokens(caller callerResult) *domain.RegisterTokens {
	tokens := h.RegisterTokens.For(caller.agentsPerson)
	claim, onPhone := caller.jwtClaims[idpcrypto.PeerIDClaim].(string)
	if !onPhone || caller.account == nil {
		return tokens
	}
	// One that is no UUID stays the zero one, on which nobody is signed in.
	id, _ := uuid.Parse(claim)
	return tokens.On(&id, caller.account.UserID)
}

// noKey is a signing key that is not there as the 503 it is; the cause is logged.
func (h *Handler) noKey(ctx context.Context, err error) error {
	if errors.Is(err, domain.ErrNoDownloadKey) {
		h.logFailure(ctx, err)
		return idpcrypto.Unavailable("no token that connects a device can be made now")
	}
	return err
}

// cliDownloads performs a best-effort lookup of the newest CLI SHA-256 hashes.
// It returns nil when qits-artifacts is unconfigured or unreachable so minting never fails.
func (h *Handler) cliDownloads(ctx context.Context) []apigen.CLIDownload {
	if h.Artifacts == nil {
		return nil
	}
	info := h.Artifacts.CLIInfo(ctx)
	if len(info) == 0 {
		return nil
	}
	out := make([]apigen.CLIDownload, len(info))
	for i, d := range info {
		out[i] = apigen.CLIDownload{
			Platform: d.Platform,
			Version:  d.Version,
			Sha256:   d.SHA256,
		}
	}
	return out
}

// mintConnecting mints an invitation that also connects a device.
func (h *Handler) mintConnecting(ctx context.Context, ttl time.Duration, refused refusals[apigen.MintRegisterTokenAnswer]) (apigen.MintRegisterTokenAnswer, error) {
	caller := callerOf(ctx)
	mint, err := h.registerTokens(caller).MintConnecting(ctx, registerTokenActor(caller), ttl)
	if err != nil {
		return refuse(h, ctx, h.noKey(ctx, err), refused)
	}
	private, public, open := h.links(ctx, mint)
	return noStore(apigen.MintRegisterToken201(apigen.MintResponse{
		ID: mint.ID.String(), Token: mint.Token, CreatedAt: formatInstant(mint.CreatedAt), ExpiresAt: formatInstant(mint.ExpiresAt),
		PrivateURL: private, PublicURL: public, PublicOpen: &open, CliDownloads: h.cliDownloads(ctx),
	})), nil
}

// GetRegisterDevice tells whoever holds an open invitation which device joined with it.
func (h *Handler) GetRegisterDevice(ctx context.Context, call apigen.GetRegisterDeviceCall) (apigen.GetRegisterDeviceAnswer, error) {
	refused := refusals[apigen.GetRegisterDeviceAnswer]{400: apigen.GetRegisterDevice400, 401: apigen.GetRegisterDevice401, 500: apigen.GetRegisterDevice500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	device, err := h.RegisterTokens.JoinedDevice(ctx, strings.TrimSpace(req.Token))
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	var out apigen.RegisterDevice
	if device != nil {
		joined := device.JoinedAt.UTC()
		out = apigen.RegisterDevice{Name: device.Name, JoinedAt: &joined}
	}
	return apigen.GetRegisterDevice200(out).With("Cache-Control", "no-store"), nil
}

// MintDeviceToken mints a token for one device of a user: the caller, or whom an admin, an admin agent or
// a service client names.
func (h *Handler) MintDeviceToken(ctx context.Context, call apigen.MintDeviceTokenCall) (apigen.MintDeviceTokenAnswer, error) {
	refused := refusals[apigen.MintDeviceTokenAnswer]{400: apigen.MintDeviceToken400, 403: apigen.MintDeviceToken403, 404: apigen.MintDeviceToken404,
		409: apigen.MintDeviceToken409, 500: apigen.MintDeviceToken500, 503: apigen.MintDeviceToken503}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	if req == nil {
		req = &apigen.MintDeviceRequest{}
	}
	ttl, err := registerTokenTTL(req.TTL)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	user, err := deviceOwner(callerOf(ctx), req.UserID)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	mint, err := h.registerTokens(callerOf(ctx)).MintDevice(ctx, registerTokenActor(callerOf(ctx)), ttl, user)
	if err != nil {
		return refuse(h, ctx, h.noKey(ctx, err), refused)
	}
	private, public, open := h.links(ctx, mint)
	var outside *string // null where the platform has no public ingress
	if public != "" {
		outside = &public
	}
	return noStore(apigen.MintDeviceToken201(apigen.DeviceToken{
		ID: mint.ID.String(), Token: mint.Token, UserID: user.String(), CreatedAt: formatInstant(mint.CreatedAt), ExpiresAt: formatInstant(mint.ExpiresAt),
		PrivateURL: private, PublicURL: outside, PublicOpen: open, CliDownloads: h.cliDownloads(ctx),
	})), nil
}

// deviceOwner is the user a caller may mint a device token for.
func deviceOwner(caller callerResult, asked string) (uuid.UUID, error) {
	if asked == "" {
		if caller.account == nil {
			return uuid.Nil, idpcrypto.InvalidRequest("userId is required: only a person has devices")
		}
		return caller.account.UserID, nil
	}
	user, err := uuid.Parse(asked)
	if err != nil {
		return uuid.Nil, idpcrypto.InvalidRequest("userId is no id of a user")
	}
	// A person without qits:admin learns nothing here of whether that user exists.
	if caller.account != nil && user != caller.account.UserID && !caller.account.HasRole(idpcrypto.RoleAdmin) {
		return uuid.Nil, idpcrypto.AccessDenied("only qits:admin may make a token for somebody else")
	}
	return user, nil
}

func (h *Handler) ListDeviceTokens(ctx context.Context, _ apigen.ListDeviceTokensCall) (apigen.ListDeviceTokensAnswer, error) {
	list, err := h.RegisterTokens.ListOwn(ctx, callerOf(ctx).account.UserID)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListDeviceTokensAnswer]{500: apigen.ListDeviceTokens500})
	}
	return noStore(apigen.ListDeviceTokens200(invitationViews(list))), nil
}

func (h *Handler) RevokeDeviceToken(ctx context.Context, call apigen.RevokeDeviceTokenCall) (apigen.RevokeDeviceTokenAnswer, error) {
	id, err := uuid.Parse(call.ID())
	if err != nil {
		err = idpcrypto.NotFound("no such device token")
	} else {
		err = h.RegisterTokens.RevokeOwn(ctx, id, callerOf(ctx).account.UserID, registerTokenActor(callerOf(ctx)))
	}
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.RevokeDeviceTokenAnswer]{404: apigen.RevokeDeviceToken404, 409: apigen.RevokeDeviceToken409, 500: apigen.RevokeDeviceToken500})
	}
	h.Door.Wake()
	return apigen.RevokeDeviceToken204(), nil
}
