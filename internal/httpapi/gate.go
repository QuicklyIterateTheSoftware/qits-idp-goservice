package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
	idpcrypto "qits.wohlben.eu/qits-idp-goservice/internal/crypto"
	"qits.wohlben.eu/qits-integrations-golib/apicall"
)

// caller says who sends a request, or why he may not (callerResult.err).
type caller func(h *Handler, ctx context.Context, r *http.Request) callerResult

func staticSystem(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireStaticSystem(ctx, r)
}

// publicEndpointRegistrar is one of the service clients that may say what a service publishes.
func publicEndpointRegistrar(h *Handler, ctx context.Context, r *http.Request) callerResult {
	res := h.requireStaticSystem(ctx, r)
	if res.err == nil && !h.Cfg.PublicEndpointRegistrars[res.client.ClientID] {
		return callerResult{err: idpcrypto.AccessDenied("only a registrar of public endpoints may write them")}
	}
	return res
}

// serviceProjectRegistrar is one of the service clients that may say which project a service belongs to.
func serviceProjectRegistrar(h *Handler, ctx context.Context, r *http.Request) callerResult {
	res := h.requireStaticSystem(ctx, r)
	if res.err == nil && !h.Cfg.ServiceProjectRegistrars[res.client.ClientID] {
		return callerResult{err: idpcrypto.AccessDenied("only a registrar of service projects may write them")}
	}
	return res
}

// serviceClientManager is one of the service clients that may create, rotate and
// delete service clients: every other one could take over any service.
func serviceClientManager(h *Handler, ctx context.Context, r *http.Request) callerResult {
	res := h.requireStaticSystem(ctx, r)
	if res.err == nil && !h.Cfg.ServiceClientManagers[res.client.ClientID] {
		asked := r.PathValue("clientId")
		if asked == "" { // create names the client in its body
			var body struct {
				ClientID string `json:"clientId"`
			}
			_ = json.NewDecoder(io.LimitReader(r.Body, MaxBodyBytes)).Decode(&body)
			asked = body.ClientID
		}
		h.warnRefused(ctx, r, res.client.ClientID, asked)
		return callerResult{err: idpcrypto.AccessDenied("only a manager of service clients may do this")}
	}
	return res
}

// warnRefused logs a service client that asks for what only named ones may do.
func (h *Handler) warnRefused(ctx context.Context, r *http.Request, caller, asked string) {
	if h.Log != nil {
		h.Log.WarnContext(ctx, "a service client asked for what it may not do; it was refused",
			"caller", caller, "asked_client", asked, "method", r.Method, "path", r.URL.Path)
	}
}

func browserSession(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireBrowserSession(ctx, r)
}

// sessionAlone also refuses a session beside an Authorization header.
func sessionAlone(h *Handler, ctx context.Context, r *http.Request) callerResult {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		return callerResult{err: idpcrypto.AccessDenied("browser session required")}
	}
	return h.requireBrowserSession(ctx, r)
}

func sessionOrCLIBearer(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireSessionOrCLIBearer(ctx, r)
}

func registerTokenCaller(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireRegisterTokenCaller(ctx, r)
}

func admin(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireAdmin(ctx, r, false)
}

func adminNoService(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireAdminNoService(ctx, r)
}

func person(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requirePerson(ctx, r)
}

func deviceTokenMinter(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireDeviceTokenMinter(ctx, r)
}

func adminOrDesk(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireAdmin(ctx, r, true)
}

func systemOrAgent(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireBasicRoles(ctx, r, idpcrypto.RoleSystem, idpcrypto.RoleAgent)
}

func serviceClientReader(h *Handler, ctx context.Context, r *http.Request) callerResult {
	return h.requireServiceClientReader(ctx, r)
}

// clientItselfOrSystem lets a client hand itself back, whatever its roles.
func clientItselfOrSystem(h *Handler, ctx context.Context, r *http.Request) callerResult {
	res := h.authenticateBasicClient(ctx, r)
	if res.err == nil && res.client.ClientID != r.PathValue("clientId") && (res.client.Commissioned || !res.client.HasRole(idpcrypto.RoleSystem)) {
		return callerResult{err: idpcrypto.AccessDenied("insufficient role")}
	}
	return res
}

// tokenItselfOrSystem lets a commissioned token be its own bearer; which token it may delete, the
// operation says.
func tokenItselfOrSystem(h *Handler, ctx context.Context, r *http.Request) callerResult {
	tok, ok := parseBearerHeader(strings.TrimSpace(r.Header.Get("Authorization")))
	if !ok {
		return h.requireStaticSystem(ctx, r)
	}
	if !strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
		return callerResult{err: idpcrypto.InvalidClient("invalid bearer token")}
	}
	rec, found, err := h.CommissionedTokens.Introspect(ctx, tok)
	if err != nil {
		return callerResult{err: err}
	}
	if !found {
		return callerResult{err: idpcrypto.InvalidClient("invalid bearer token")}
	}
	return callerResult{opaqueToken: &rec}
}

// serviceClientCollector is one of the service clients that may run the clean-up:
// it deletes each service client that the caller does not claim.
func serviceClientCollector(h *Handler, ctx context.Context, r *http.Request) callerResult {
	res := liveServiceClient(h, ctx, r)
	if res.err == nil && !h.Cfg.ServiceClientCollectors[res.collectorID] {
		h.warnRefused(ctx, r, res.collectorID, "")
		return callerResult{err: idpcrypto.AccessDenied("only a collector of service clients may do this")}
	}
	return res
}

// liveServiceClient has qits:system, and comes by Basic or by its bearer.
func liveServiceClient(h *Handler, ctx context.Context, r *http.Request) callerResult {
	tok, ok := parseBearerHeader(strings.TrimSpace(r.Header.Get("Authorization")))
	if !ok {
		res := h.requireStaticSystem(ctx, r)
		if res.err == nil {
			res.collectorID = res.client.ClientID
		}
		return res
	}
	if strings.HasPrefix(tok, idpcrypto.TokenValuePrefix) {
		return callerResult{err: idpcrypto.AccessDenied("service client required")}
	}
	claims, _, err := h.Keys.VerifyJWT(ctx, tok)
	if err != nil {
		return callerResult{err: bearerRefusal(err)}
	}
	groups := claimStringSlice(claims["groups"])
	sub, _ := claims["sub"].(string)
	live := containsStr(groups, idpcrypto.RoleSystem) && !strings.HasPrefix(sub, idpcrypto.DynamicClientPrefix)
	if live {
		if live, err = h.ServiceClients.Exists(ctx, sub); err != nil {
			return callerResult{err: err}
		}
	}
	if !live {
		return callerResult{err: idpcrypto.AccessDenied("live service client with qits:system required")}
	}
	return callerResult{jwtClaims: claims, collectorID: sub}
}

// callers are who may call the operations.
var callers = map[apicall.Operation]caller{
	apigen.OpSetPassword:   browserSession,
	apigen.OpListPasskeys:  sessionAlone,
	apigen.OpDeletePasskey: sessionAlone,

	apigen.OpListRememberedDevices:  sessionOrCLIBearer,
	apigen.OpRevokeRememberedDevice: sessionOrCLIBearer,
	apigen.OpListDevices:            browserSession,
	apigen.OpRevokeDevice:           browserSession,
	apigen.OpListWorkstations:       browserSession,
	apigen.OpRevokeWorkstation:      browserSession,

	apigen.OpMintRegisterToken:   registerTokenCaller,
	apigen.OpGetRegisterToken:    registerTokenCaller,
	apigen.OpListRegisterTokens:  adminNoService,
	apigen.OpRevokeRegisterToken: adminNoService,
	apigen.OpListDeviceTokens:    person,
	apigen.OpMintDeviceToken:     deviceTokenMinter,
	apigen.OpRevokeDeviceToken:   person,
	apigen.OpListUsers:           admin,
	apigen.OpDeleteUser:          admin,
	apigen.OpListUserSubjects:    adminOrDesk,

	apigen.OpIntrospectSession:    staticSystem,
	apigen.OpCommissionClient:     staticSystem,
	apigen.OpListClients:          systemOrAgent,
	apigen.OpReplaceClientGitRefs: staticSystem,
	apigen.OpDecommissionClient:   clientItselfOrSystem,
	apigen.OpCommissionToken:      staticSystem,
	apigen.OpIntrospectToken:      staticSystem,
	apigen.OpListTokens:           systemOrAgent,
	apigen.OpReplaceTokenGitRefs:  staticSystem,
	apigen.OpDeleteToken:          tokenItselfOrSystem,

	apigen.OpCreateServiceClient:                 serviceClientManager,
	apigen.OpListServiceClients:                  serviceClientReader,
	apigen.OpGetServiceClient:                    serviceClientReader,
	apigen.OpRotateServiceClientSecret:           serviceClientManager,
	apigen.OpDeleteServiceClient:                 serviceClientManager,
	apigen.OpReplaceServiceClientPublicEndpoints: publicEndpointRegistrar,
	apigen.OpReplaceServiceClientProject:         serviceProjectRegistrar,
	apigen.OpCollectServiceClients:               serviceClientCollector,
}

// open are the operations without a gate: they need no credential, or check their own.
var open = map[apicall.Operation]bool{
	apigen.OpGetOpenIDConfiguration: true, apigen.OpGetJwks: true, apigen.OpIssueToken: true, apigen.OpAuthorize: true,
	apigen.OpGetReturnLocation: true, apigen.OpLogin: true, apigen.OpGetLoginOptions: true, apigen.OpRegister: true,
	apigen.OpGetRegisterOptions: true, apigen.OpGetRegisterDevice: true, apigen.OpConnectDevice: true, apigen.OpResume: true, apigen.OpLogout: true,
	apigen.OpHealth: true, apigen.OpHealthLive: true, apigen.OpHealthReady: true, apigen.OpHealthWell: true, apigen.OpOpenapi: true,
}

type callerKey struct{}

// callerOf is who the gate let in.
func callerOf(ctx context.Context) callerResult {
	c, _ := ctx.Value(callerKey{}).(callerResult)
	return c
}

// gate finds the caller of an operation, and answers one who may not call it: 401 with its challenge,
// or 403.
func (h *Handler) gate(op apicall.Operation, next http.Handler) http.Handler {
	if open[op] {
		return next
	}
	who := callers[op]
	if who == nil {
		panic("the operation " + op.ID + " has no callers")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := who(h, r.Context(), r)
		if c.err != nil {
			h.writeError(w, r, c.err)
			return
		}
		c.cookies = r.Header.Values("Cookie")
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, c)))
	})
}

// failed is the body of a 500 that no operation answered itself: an answer that could not be written.
func (h *Handler) failed(*http.Request, error) any {
	_, body := errorOf(errors.New("failed"))
	return apigen.OAuthError(body)
}

func noBody(err error) bool { return errors.Is(err, io.EOF) }
