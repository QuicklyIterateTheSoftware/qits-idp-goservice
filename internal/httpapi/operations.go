package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-idp-goservice/internal/domain"
	"qits.wohlben.eu/qits-integrations-golib/publicgrant"
)

// The typed operations of docs/openapi.yml. Each finds its caller, whom the gate has let in (gate.go),
// with callerOf. The operations of the protocols and those that set cookies are raw: oidc.go, auth.go.

// refusals are an operation's answers to an error, by status.
type refusals[A any] map[int]func(apigen.OAuthError) A

// refuse is the answer to err. An error that is no refusal, or one the operation has no answer for, is
// the 500, which says nothing of the cause: that is logged.
func refuse[A interface{ With(name, value string) A }](h *Handler, ctx context.Context, err error, answers refusals[A]) (A, error) {
	h.logFailure(ctx, err)
	status, body := errorOf(err)
	if answers[status] == nil {
		status, body = errorOf(errors.New("no answer of the operation"))
	}
	return noStore(answers[status](apigen.OAuthError(body))), nil
}

func noStore[A interface{ With(name, value string) A }](a A) A {
	return a.With("Cache-Control", "no-store").With("Pragma", "no-cache")
}

// unreadable is the refusal of a body that is not what the operation takes: why, or that it could not
// be read at all.
func unreadable(err error, why string) error {
	if err != nil && !errors.As(err, new(*json.SyntaxError)) && !errors.As(err, new(*json.UnmarshalTypeError)) &&
		!errors.As(err, new(*http.MaxBytesError)) && !noBody(err) {
		why = "invalid request body"
	}
	return idpcrypto.InvalidRequest(why)
}

func (h *Handler) GetReturnLocation(ctx context.Context, call apigen.GetReturnLocationCall) (apigen.GetReturnLocationAnswer, error) {
	loc := BrowserSsoReturnLocation(h.Cfg, call.ReturnHost(), call.ReturnPath())
	return noStore(apigen.GetReturnLocation200(apigen.ReturnLocation{Location: loc})), nil
}

func (h *Handler) SetPassword(ctx context.Context, call apigen.SetPasswordCall) (apigen.SetPasswordAnswer, error) {
	refused := refusals[apigen.SetPasswordAnswer]{400: apigen.SetPassword400, 401: apigen.SetPassword401, 500: apigen.SetPassword500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	if err := h.Users.SetPassword(ctx, callerOf(ctx).account.UserID, req.Password); err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.SetPassword204(), nil
}

func (h *Handler) ListPasskeys(ctx context.Context, _ apigen.ListPasskeysCall) (apigen.ListPasskeysAnswer, error) {
	list, err := h.Users.ListPasskeys(ctx, callerOf(ctx).account.UserID)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListPasskeysAnswer]{500: apigen.ListPasskeys500})
	}
	out := make([]apigen.Passkey, 0, len(list))
	for _, pk := range list {
		out = append(out, apigen.Passkey{CredentialID: pk.CredentialID, Aaguid: pk.AAGUID.String(), CreatedAt: pk.CreatedAt.UTC()})
	}
	return noStore(apigen.ListPasskeys200(out)), nil
}

func (h *Handler) DeletePasskey(ctx context.Context, call apigen.DeletePasskeyCall) (apigen.DeletePasskeyAnswer, error) {
	if err := h.Users.RemovePasskey(ctx, callerOf(ctx).account.UserID, call.CredentialID()); err != nil {
		return refuse(h, ctx, err, refusals[apigen.DeletePasskeyAnswer]{404: apigen.DeletePasskey404, 409: apigen.DeletePasskey409, 500: apigen.DeletePasskey500})
	}
	return apigen.DeletePasskey204(), nil
}

func (h *Handler) ListRememberedDevices(ctx context.Context, _ apigen.ListRememberedDevicesCall) (apigen.ListRememberedDevicesAnswer, error) {
	caller := callerOf(ctx)
	var currentDevID *uuid.UUID
	if caller.session != nil {
		currentDevID = caller.session.DeviceID
		if currentDevID == nil {
			if devVal, present, dup := StrictCookieValue(caller.cookies, deviceCookieName(h.Cfg)); present && !dup && devVal != "" {
				id, err := h.Devices.DeviceIDForSecret(ctx, caller.account.UserID, devVal)
				if err != nil {
					return refuse(h, ctx, err, refusals[apigen.ListRememberedDevicesAnswer]{500: apigen.ListRememberedDevices500})
				}
				currentDevID = id
			}
		}
	}
	list, err := h.Devices.ListLive(ctx, caller.account.UserID, currentDevID)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListRememberedDevicesAnswer]{500: apigen.ListRememberedDevices500})
	}
	out := make([]apigen.RememberedDevice, 0, len(list))
	for _, d := range list {
		out = append(out, apigen.RememberedDevice{
			ID:                d.ID.String(),
			Label:             d.Label,
			CreatedAt:         d.CreatedAt.UTC(),
			LastUsedAt:        d.LastUsedAt.UTC(),
			ExpiresAt:         d.ExpiresAt.UTC(),
			AbsoluteExpiresAt: d.AbsoluteExpiresAt.UTC(),
			Current:           d.Current,
		})
	}
	return noStore(apigen.ListRememberedDevices200(out)), nil
}

func (h *Handler) RevokeRememberedDevice(ctx context.Context, call apigen.RevokeRememberedDeviceCall) (apigen.RevokeRememberedDeviceAnswer, error) {
	if err := revoke(ctx, h.Devices.Revoke, call.ID()); err != nil {
		return refuse(h, ctx, err, refusals[apigen.RevokeRememberedDeviceAnswer]{404: apigen.RevokeRememberedDevice404, 500: apigen.RevokeRememberedDevice500})
	}
	return apigen.RevokeRememberedDevice204(), nil
}

// revoke ends one of the caller's own devices; one of somebody else is not there.
func revoke(ctx context.Context, end func(ctx context.Context, user, device uuid.UUID) (bool, error), id string) error {
	device, err := uuid.Parse(id)
	if err != nil {
		return idpcrypto.NotFound("no such device")
	}
	found, err := end(ctx, callerOf(ctx).account.UserID, device)
	if err == nil && !found {
		err = idpcrypto.NotFound("no such device")
	}
	return err
}

func (h *Handler) ListDevices(ctx context.Context, _ apigen.ListDevicesCall) (apigen.ListDevicesAnswer, error) {
	out, err := h.devicesOf(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListDevicesAnswer]{500: apigen.ListDevices500})
	}
	return apigen.ListDevices200(out), nil
}

func (h *Handler) ListWorkstations(ctx context.Context, _ apigen.ListWorkstationsCall) (apigen.ListWorkstationsAnswer, error) {
	out, err := h.devicesOf(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListWorkstationsAnswer]{500: apigen.ListWorkstations500})
	}
	return apigen.ListWorkstations200(out), nil
}

// devicesOf are the caller's sign-ins with a public client. /idp/api/devices and
// /idp/api/workstations name the same.
func (h *Handler) devicesOf(ctx context.Context) ([]apigen.Device, error) {
	list, err := h.Workstations.List(ctx, callerOf(ctx).account.UserID)
	if err != nil {
		return nil, err
	}
	out := make([]apigen.Device, 0, len(list))
	for _, d := range list {
		device := apigen.Device{ID: d.ID.String(), ClientID: d.ClientID, Kind: d.Kind, CreatedAt: d.CreatedAt.UTC(), ExpiresAt: d.ExpiresAt.UTC(), RevokedAt: nil, PeerID: nil}
		if d.RevokedAt != nil {
			t := d.RevokedAt.UTC()
			device.RevokedAt = &t
		}
		if d.PeerID != nil {
			p := d.PeerID.String()
			device.PeerID = &p
		}
		out = append(out, device)
	}
	return out, nil
}

func (h *Handler) RevokeDevice(ctx context.Context, call apigen.RevokeDeviceCall) (apigen.RevokeDeviceAnswer, error) {
	if err := revoke(ctx, h.Workstations.Revoke, call.FamilyID()); err != nil {
		return refuse(h, ctx, err, refusals[apigen.RevokeDeviceAnswer]{404: apigen.RevokeDevice404, 500: apigen.RevokeDevice500})
	}
	return apigen.RevokeDevice204(), nil
}

func (h *Handler) RevokeWorkstation(ctx context.Context, call apigen.RevokeWorkstationCall) (apigen.RevokeWorkstationAnswer, error) {
	if err := revoke(ctx, h.Workstations.Revoke, call.FamilyID()); err != nil {
		return refuse(h, ctx, err, refusals[apigen.RevokeWorkstationAnswer]{404: apigen.RevokeWorkstation404, 500: apigen.RevokeWorkstation500})
	}
	return apigen.RevokeWorkstation204(), nil
}

// registerTokenActor is who mints or revokes, as the register token records it.
func registerTokenActor(caller callerResult) string {
	switch {
	case caller.onboardingClientID != "":
		return caller.onboardingClientID
	case caller.client != nil:
		return caller.client.ClientID
	case caller.account != nil:
		return "user:" + caller.account.UserID.String()
	case caller.adminAgent != "":
		return caller.adminAgent
	}
	return ""
}

func (h *Handler) MintRegisterToken(ctx context.Context, call apigen.MintRegisterTokenCall) (apigen.MintRegisterTokenAnswer, error) {
	refused := refusals[apigen.MintRegisterTokenAnswer]{400: apigen.MintRegisterToken400,
		403: func(apigen.OAuthError) apigen.MintRegisterTokenAnswer { return apigen.MintRegisterToken403() }, 500: apigen.MintRegisterToken500, 503: apigen.MintRegisterToken503}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	// The bootstrap, qits-onboarding and older CLIs send no body.
	if req == nil {
		req = &apigen.MintRequest{}
	}
	ttl, err := registerTokenTTL(req.TTL)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	if req.Connect != nil && *req.Connect {
		return h.mintConnecting(ctx, ttl, refused)
	}
	mint, err := h.registerTokens(callerOf(ctx)).Mint(ctx, registerTokenActor(callerOf(ctx)), ttl)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return noStore(apigen.MintRegisterToken201(apigen.MintResponse{
		ID: mint.ID.String(), Token: mint.Token, CreatedAt: formatInstant(mint.CreatedAt), ExpiresAt: formatInstant(mint.ExpiresAt),
	})), nil
}

// ListRegisterTokens is the record of all invitations (qits-5478). Never a token or its hash.
func (h *Handler) ListRegisterTokens(ctx context.Context, _ apigen.ListRegisterTokensCall) (apigen.ListRegisterTokensAnswer, error) {
	list, err := h.RegisterTokens.List(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListRegisterTokensAnswer]{500: apigen.ListRegisterTokens500})
	}
	return noStore(apigen.ListRegisterTokens200(invitationViews(list))), nil
}

func invitationViews(list []domain.Invitation) []apigen.Invitation {
	out := make([]apigen.Invitation, 0, len(list))
	for _, i := range list {
		view := apigen.Invitation{
			Purpose: i.Purpose, UserID: i.UserID.String(), Username: i.Username, DeviceName: i.DeviceName, JoinedAt: formatOptional(i.JoinedAt),
			ID: i.ID.String(), State: i.State, MintedBy: i.MintedBy, MintedByName: i.MintedByName,
			CreatedAt: formatInstant(i.CreatedAt), ExpiresAt: formatInstant(i.ExpiresAt),
			ConsumedAt: formatOptional(i.ConsumedAt), CreatedUserID: nil, CreatedUsername: i.CreatedUsername,
			RevokedAt: formatOptional(i.RevokedAt), RevokedBy: i.RevokedBy, RevokedByName: i.RevokedByName,
		}
		if i.CreatedUserID != nil {
			v := i.CreatedUserID.String()
			view.CreatedUserID = &v
		}
		out = append(out, view)
	}
	return out
}

func (h *Handler) RevokeRegisterToken(ctx context.Context, call apigen.RevokeRegisterTokenCall) (apigen.RevokeRegisterTokenAnswer, error) {
	id, err := uuid.Parse(call.ID())
	if err != nil {
		err = idpcrypto.NotFound("no such register token")
	} else {
		err = h.RegisterTokens.Revoke(ctx, id, registerTokenActor(callerOf(ctx)))
	}
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.RevokeRegisterTokenAnswer]{404: apigen.RevokeRegisterToken404, 409: apigen.RevokeRegisterToken409, 500: apigen.RevokeRegisterToken500})
	}
	h.Door.Wake()
	return apigen.RevokeRegisterToken204(), nil
}

// GetRegisterToken reads one register token back by id (qits-4230): whether it was spent, when, and by
// which user it was. Never the token or its hash.
func (h *Handler) GetRegisterToken(ctx context.Context, call apigen.GetRegisterTokenCall) (apigen.GetRegisterTokenAnswer, error) {
	refused := refusals[apigen.GetRegisterTokenAnswer]{404: apigen.GetRegisterToken404, 500: apigen.GetRegisterToken500}
	id, err := uuid.Parse(call.ID())
	if err != nil {
		return refuse(h, ctx, idpcrypto.NotFound("no such register token"), refused)
	}
	rec, found, err := h.RegisterTokens.ByID(ctx, id)
	if err == nil && !found {
		err = idpcrypto.NotFound("no such register token")
	}
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	out := apigen.RegisterTokenView{ID: rec.ID.String(), CreatedAt: formatInstant(rec.CreatedAt), ConsumedAt: formatOptional(rec.ConsumedAt), CreatedUserID: nil}
	if rec.CreatedUserID != nil {
		v := rec.CreatedUserID.String()
		out.CreatedUserID = &v
	}
	return noStore(apigen.GetRegisterToken200(out)), nil
}

func (h *Handler) ListUsers(ctx context.Context, _ apigen.ListUsersCall) (apigen.ListUsersAnswer, error) {
	list, err := h.Users.List(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListUsersAnswer]{500: apigen.ListUsers500})
	}
	out := make([]apigen.UserView, 0, len(list))
	for _, u := range list {
		out = append(out, apigen.UserView{Username: u.Username, CreatedAt: formatInstant(u.CreatedAt), Roles: u.Roles})
	}
	return apigen.ListUsers200(out).With("Cache-Control", "no-store"), nil
}

func (h *Handler) DeleteUser(ctx context.Context, call apigen.DeleteUserCall) (apigen.DeleteUserAnswer, error) {
	var selfID *uuid.UUID
	if caller := callerOf(ctx); caller.account != nil {
		id := caller.account.UserID
		selfID = &id
	}
	if err := h.Users.Delete(ctx, call.Username(), selfID, registerTokenActor(callerOf(ctx))); err != nil {
		return refuse(h, ctx, err, refusals[apigen.DeleteUserAnswer]{404: apigen.DeleteUser404, 409: apigen.DeleteUser409, 500: apigen.DeleteUser500})
	}
	h.Door.Wake()
	return apigen.DeleteUser204(), nil
}

func (h *Handler) ListUserSubjects(ctx context.Context, _ apigen.ListUserSubjectsCall) (apigen.ListUserSubjectsAnswer, error) {
	list, err := h.Users.List(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListUserSubjectsAnswer]{500: apigen.ListUserSubjects500})
	}
	out := make([]apigen.SubjectView, 0, len(list))
	for _, u := range list {
		out = append(out, apigen.SubjectView{Subject: u.UserID.String(), Username: u.Username})
	}
	return apigen.ListUserSubjects200(out).With("Cache-Control", "no-store"), nil
}

func (h *Handler) IntrospectSession(ctx context.Context, call apigen.IntrospectSessionCall) (apigen.IntrospectSessionAnswer, error) {
	refused := refusals[apigen.IntrospectSessionAnswer]{400: apigen.IntrospectSession400, 404: apigen.IntrospectSession404, 500: apigen.IntrospectSession500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil || strings.TrimSpace(req.Token) == "" {
		return refuse(h, ctx, unreadable(err, "token is required"), refused)
	}
	sess, _, live, err := h.Sessions.Introspect(ctx, req.Token)
	if err == nil && !live {
		err = idpcrypto.NotFound("no live session")
	}
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return noStore(apigen.IntrospectSession200(apigen.SessionView{
		UserID:    sess.Account.UserID.String(),
		Username:  sess.Account.Username,
		Roles:     sess.Account.Roles,
		ExpiresAt: formatInstant(sess.ExpiresAt),
	})), nil
}

// checkAdminAgentCommission refuses a service client that commissions an admin agent, as a token or as a
// client, without the role for it (qits-5597), and logs its name.
func (h *Handler) checkAdminAgentCommission(ctx context.Context, contextKind string) error {
	client := callerOf(ctx).client
	if !containsStr(idpcrypto.CommissionRoles(strings.TrimSpace(contextKind)), idpcrypto.RoleAdminAgent) ||
		client.HasRole(idpcrypto.RoleAdminAgentCommissioner) {
		return nil
	}
	if h.Log != nil {
		h.Log.WarnContext(ctx, "a service client without the role for it asked to commission an admin agent; it was refused",
			"caller", client.ClientID)
	}
	return idpcrypto.AccessDenied(idpcrypto.RoleAdminAgentCommissioner + " is required to commission an admin agent")
}

func (h *Handler) CommissionClient(ctx context.Context, call apigen.CommissionClientCall) (apigen.CommissionClientAnswer, error) {
	refused := refusals[apigen.CommissionClientAnswer]{400: apigen.CommissionClient400, 403: apigen.CommissionClient403, 500: apigen.CommissionClient500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	if err := h.checkAdminAgentCommission(ctx, req.ContextKind); err != nil {
		return refuse(h, ctx, err, refused)
	}
	rec, err := h.DynamicClients.Commission(ctx, callerOf(ctx).client.ClientID, req.ContextKind, req.ContextID, req.Claims, req.GitRefs)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return noStore(apigen.CommissionClient201(apigen.CommissionResponse{
		ClientID:    rec.ClientID,
		Secret:      rec.Secret,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
	})), nil
}

func (h *Handler) ListClients(ctx context.Context, _ apigen.ListClientsCall) (apigen.ListClientsAnswer, error) {
	list, err := h.DynamicClients.ListByOwner(ctx, callerOf(ctx).client.ClientID)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListClientsAnswer]{500: apigen.ListClients500})
	}
	out := make([]apigen.CommissionView, 0, len(list))
	for _, rec := range list {
		out = append(out, clientViewOf(rec))
	}
	return apigen.ListClients200(out), nil
}

func (h *Handler) ReplaceClientGitRefs(ctx context.Context, call apigen.ReplaceClientGitRefsCall) (apigen.ReplaceClientGitRefsAnswer, error) {
	refused := refusals[apigen.ReplaceClientGitRefsAnswer]{400: apigen.ReplaceClientGitRefs400, 404: apigen.ReplaceClientGitRefs404, 500: apigen.ReplaceClientGitRefs500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	rec, err := h.DynamicClients.ReplaceGitRefs(ctx, callerOf(ctx).client.ClientID, call.ClientID(), req.GitRefs)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.ReplaceClientGitRefs200(clientViewOf(rec)), nil
}

func clientViewOf(rec domain.CommissionedClientRecord) apigen.CommissionView {
	return apigen.CommissionView{
		ClientID:    rec.ClientID,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
	}
}

func (h *Handler) DecommissionClient(ctx context.Context, call apigen.DecommissionClientCall) (apigen.DecommissionClientAnswer, error) {
	if err := h.DynamicClients.Decommission(ctx, callerOf(ctx).client.ClientID, call.ClientID()); err != nil {
		return refuse(h, ctx, err, refusals[apigen.DecommissionClientAnswer]{404: apigen.DecommissionClient404, 500: apigen.DecommissionClient500})
	}
	return apigen.DecommissionClient204(), nil
}

func (h *Handler) CommissionToken(ctx context.Context, call apigen.CommissionTokenCall) (apigen.CommissionTokenAnswer, error) {
	refused := refusals[apigen.CommissionTokenAnswer]{400: apigen.CommissionToken400, 403: apigen.CommissionToken403, 409: apigen.CommissionToken409, 500: apigen.CommissionToken500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	var person *uuid.UUID
	if req.UserID != "" {
		id, err := uuid.Parse(req.UserID)
		if err != nil {
			return refuse(h, ctx, idpcrypto.InvalidRequest("userId is no id of a user"), refused)
		}
		person = &id
	}
	if err := h.checkAdminAgentCommission(ctx, req.ContextKind); err != nil {
		return refuse(h, ctx, err, refused)
	}
	rec, err := h.CommissionedTokens.Commission(ctx, callerOf(ctx).client.ClientID, req.ContextKind, req.ContextID, req.Claims, req.GitRefs, req.ExpiresIn, person)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return noStore(apigen.CommissionToken201(apigen.CommissionResponse1{
		TokenID:     rec.TokenID.String(),
		Token:       rec.Token,
		Subject:     rec.Subject,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
		ExpiresAt:   formatOptional(rec.ExpiresAt),
	})), nil
}

func (h *Handler) IntrospectToken(ctx context.Context, call apigen.IntrospectTokenCall) (apigen.IntrospectTokenAnswer, error) {
	refused := refusals[apigen.IntrospectTokenAnswer]{400: apigen.IntrospectToken400, 404: apigen.IntrospectToken404, 500: apigen.IntrospectToken500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil || strings.TrimSpace(req.Token) == "" {
		return refuse(h, ctx, unreadable(err, "token is required"), refused)
	}
	rec, live, err := h.CommissionedTokens.Introspect(ctx, req.Token)
	var issued domain.IssuedToken
	if err == nil && live {
		issued, live, err = h.Tokens.ForCommissionedToken(ctx, rec)
	}
	if err == nil && !live {
		err = idpcrypto.NotFound("no live token")
	}
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	baseRoles := idpcrypto.CommissionRoles(rec.ContextKind)
	roles := make([]string, 0, len(baseRoles)+1)
	roles = append(roles, baseRoles...)
	roles = append(roles, idpcrypto.SelfRolePrefix+rec.Subject)
	return noStore(apigen.IntrospectToken200(apigen.IntrospectionResponse{
		TokenID:     rec.TokenID.String(),
		Subject:     rec.Subject,
		Roles:       roles,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		AccessToken: issued.AccessToken,
		ExpiresIn:   issued.ExpiresIn,
		ExpiresAt:   formatOptional(rec.ExpiresAt),
	})), nil
}

func (h *Handler) ListTokens(ctx context.Context, _ apigen.ListTokensCall) (apigen.ListTokensAnswer, error) {
	list, err := h.CommissionedTokens.ListByOwner(ctx, callerOf(ctx).client.ClientID)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListTokensAnswer]{500: apigen.ListTokens500})
	}
	out := make([]apigen.TokenView, 0, len(list))
	for _, rec := range list {
		out = append(out, tokenViewOf(rec))
	}
	return apigen.ListTokens200(out), nil
}

func (h *Handler) ReplaceTokenGitRefs(ctx context.Context, call apigen.ReplaceTokenGitRefsCall) (apigen.ReplaceTokenGitRefsAnswer, error) {
	refused := refusals[apigen.ReplaceTokenGitRefsAnswer]{400: apigen.ReplaceTokenGitRefs400, 404: apigen.ReplaceTokenGitRefs404, 500: apigen.ReplaceTokenGitRefs500}
	tokenID, err := uuid.Parse(call.TokenID())
	if err != nil {
		return refuse(h, ctx, idpcrypto.NotFound("no such token"), refused)
	}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	rec, err := h.CommissionedTokens.ReplaceGitRefs(ctx, callerOf(ctx).client.ClientID, tokenID, req.GitRefs)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.ReplaceTokenGitRefs200(tokenViewOf(rec)), nil
}

func tokenViewOf(rec domain.CommissionedTokenRecord) apigen.TokenView {
	return apigen.TokenView{
		TokenID:     rec.TokenID.String(),
		Subject:     rec.Subject,
		Owner:       rec.Owner,
		ContextKind: rec.ContextKind,
		ContextID:   rec.ContextID,
		Claims:      nonNilMap(rec.Claims),
		GitRefs:     rec.GitRefs,
		CreatedAt:   formatInstant(rec.CreatedAt),
		ExpiresAt:   formatOptional(rec.ExpiresAt),
	}
}

func (h *Handler) DeleteToken(ctx context.Context, call apigen.DeleteTokenCall) (apigen.DeleteTokenAnswer, error) {
	caller := callerOf(ctx)
	tokenID, err := uuid.Parse(call.TokenID())
	if err != nil || caller.opaqueToken != nil && caller.opaqueToken.TokenID != tokenID {
		err = idpcrypto.NotFound("no such token")
	} else if caller.opaqueToken != nil {
		err = h.CommissionedTokens.Delete(ctx, caller.opaqueToken.Subject, tokenID)
	} else {
		err = h.CommissionedTokens.Delete(ctx, caller.client.ClientID, tokenID)
	}
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.DeleteTokenAnswer]{404: apigen.DeleteToken404, 500: apigen.DeleteToken500})
	}
	return apigen.DeleteToken204(), nil
}

func (h *Handler) CreateServiceClient(ctx context.Context, call apigen.CreateServiceClientCall) (apigen.CreateServiceClientAnswer, error) {
	refused := refusals[apigen.CreateServiceClientAnswer]{400: apigen.CreateServiceClient400, 409: apigen.CreateServiceClient409, 500: apigen.CreateServiceClient500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	rec, err := h.ServiceClients.Create(ctx, req.ClientID, callerOf(ctx).client.ClientID)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return noStore(apigen.CreateServiceClient201(apigen.CreatedResponse{
		ClientID: rec.ClientID, Secret: rec.Secret, CreatedBy: rec.CreatedBy, CreatedAt: formatInstant(rec.CreatedAt),
	})), nil
}

func (h *Handler) RotateServiceClientSecret(ctx context.Context, call apigen.RotateServiceClientSecretCall) (apigen.RotateServiceClientSecretAnswer, error) {
	rec, err := h.ServiceClients.Rotate(ctx, call.ClientID())
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.RotateServiceClientSecretAnswer]{404: apigen.RotateServiceClientSecret404, 500: apigen.RotateServiceClientSecret500})
	}
	return noStore(apigen.RotateServiceClientSecret200(apigen.RotatedResponse{ClientID: rec.ClientID, Secret: rec.Secret, RotatedAt: formatInstant(rec.RotatedAt)})), nil
}

func (h *Handler) ListServiceClients(ctx context.Context, _ apigen.ListServiceClientsCall) (apigen.ListServiceClientsAnswer, error) {
	list, err := h.ServiceClients.List(ctx)
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.ListServiceClientsAnswer]{500: apigen.ListServiceClients500})
	}
	out := make([]apigen.ServiceClientView, 0, len(list))
	for _, rec := range list {
		out = append(out, serviceClientViewOf(rec))
	}
	return apigen.ListServiceClients200(out), nil
}

func (h *Handler) GetServiceClient(ctx context.Context, call apigen.GetServiceClientCall) (apigen.GetServiceClientAnswer, error) {
	rec, err := h.ServiceClients.Get(ctx, call.ClientID())
	if err != nil {
		return refuse(h, ctx, err, refusals[apigen.GetServiceClientAnswer]{404: apigen.GetServiceClient404, 500: apigen.GetServiceClient500})
	}
	return apigen.GetServiceClient200(serviceClientViewOf(rec)), nil
}

func serviceClientViewOf(rec domain.ServiceClientRecord) apigen.ServiceClientView {
	view := apigen.ServiceClientView{
		ClientID: rec.ClientID, Source: rec.Source, CreatedAt: formatInstant(rec.CreatedAt), RotatedAt: formatOptional(rec.RotatedAt),
		PublicEndpoints: rec.PublicEndpoints, ServiceProject: rec.ServiceProject,
	}
	if rec.CommissionsAdminAgents {
		view.CommissionsAdminAgents = &rec.CommissionsAdminAgents
	}
	return view
}

func (h *Handler) ReplaceServiceClientPublicEndpoints(ctx context.Context, call apigen.ReplaceServiceClientPublicEndpointsCall) (apigen.ReplaceServiceClientPublicEndpointsAnswer, error) {
	refused := refusals[apigen.ReplaceServiceClientPublicEndpointsAnswer]{400: apigen.ReplaceServiceClientPublicEndpoints400, 404: apigen.ReplaceServiceClientPublicEndpoints404, 500: apigen.ReplaceServiceClientPublicEndpoints500}
	raw, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	grant, err := publicgrant.Parse(raw)
	if err == nil {
		err = grant.Validate(h.Cfg.Domain)
	}
	if err != nil {
		return refuse(h, ctx, idpcrypto.InvalidRequest(err.Error()), refused)
	}
	rec, err := h.ServiceClients.ReplacePublicEndpoints(ctx, call.ClientID(), callerOf(ctx).client.ClientID, grant)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.ReplaceServiceClientPublicEndpoints200(serviceClientViewOf(rec)), nil
}

func (h *Handler) ReplaceServiceClientProject(ctx context.Context, call apigen.ReplaceServiceClientProjectCall) (apigen.ReplaceServiceClientProjectAnswer, error) {
	refused := refusals[apigen.ReplaceServiceClientProjectAnswer]{400: apigen.ReplaceServiceClientProject400, 404: apigen.ReplaceServiceClientProject404, 500: apigen.ReplaceServiceClientProject500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	rec, err := h.ServiceClients.ReplaceProject(ctx, call.ClientID(), callerOf(ctx).client.ClientID, req.Project)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.ReplaceServiceClientProject200(serviceClientViewOf(rec)), nil
}

func (h *Handler) DeleteServiceClient(ctx context.Context, call apigen.DeleteServiceClientCall) (apigen.DeleteServiceClientAnswer, error) {
	if err := h.ServiceClients.Delete(ctx, call.ClientID(), callerOf(ctx).client.ClientID); err != nil {
		return refuse(h, ctx, err, refusals[apigen.DeleteServiceClientAnswer]{404: apigen.DeleteServiceClient404, 409: apigen.DeleteServiceClient409, 500: apigen.DeleteServiceClient500})
	}
	return apigen.DeleteServiceClient204(), nil
}

func (h *Handler) CollectServiceClients(ctx context.Context, call apigen.CollectServiceClientsCall) (apigen.CollectServiceClientsAnswer, error) {
	refused := refusals[apigen.CollectServiceClientsAnswer]{400: apigen.CollectServiceClients400, 409: apigen.CollectServiceClients409, 500: apigen.CollectServiceClients500}
	req, err := call.Body(MaxBodyBytes)
	if err != nil {
		return refuse(h, ctx, unreadable(err, "malformed json"), refused)
	}
	claimed := make(map[string]bool, len(req.Claims))
	for _, c := range req.Claims {
		if id := strings.TrimSpace(c.ClientID); id != "" {
			claimed[id] = true
		}
	}
	outcome, err := domain.CollectUnclaimedServiceClients(ctx, h.ServiceClients, req.DryRun != nil && *req.DryRun, claimed, callerOf(ctx).collectorID)
	if err != nil {
		return refuse(h, ctx, err, refused)
	}
	return apigen.CollectServiceClients200(apigen.CollectReport{
		DryRun:  outcome.DryRun,
		Removed: judgedOf(outcome.Removed),
		Kept:    judgedOf(outcome.Kept),
		KeptCounts: apigen.KeptCounts{
			Caller: int32(outcome.KeptCounts["caller"]), Claimed: int32(outcome.KeptCounts["claimed"]), Grace: int32(outcome.KeptCounts["grace"]),
		},
	}), nil
}

func judgedOf(verdicts []domain.GCVerdict) []apigen.Judged {
	out := make([]apigen.Judged, 0, len(verdicts))
	for _, v := range verdicts {
		out = append(out, apigen.Judged{ClientID: v.ClientID, CreatedAt: v.CreatedAt.Format(time.RFC3339Nano), CreatedBy: v.CreatedBy, Reason: v.Reason})
	}
	return out
}

func formatOptional(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := formatInstant(*t)
	return &s
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
