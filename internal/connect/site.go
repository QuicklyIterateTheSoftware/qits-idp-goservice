package connect

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"qits.wohlben.eu/qits-idp-goservice/internal/apigen"
)

// PublicPrefix is the one path of the public host that the idp answers, as
// .config/qits/endpoints.yml declares it. Another one needs a change there too.
const PublicPrefix = "/connect"

// PrivatePage is the page's path on the idp's own host.
const PrivatePage = "/idp/join/"

const (
	maxRedeemBytes = 4 << 10
	redeemSlots    = 4
	refusalsPerSec = 5
	refusalBurst   = 20
)

var (
	//go:embed static/index.html
	pageTemplate string
	//go:embed static/qrcode.js
	qrcodeJS string
)

// Redeemer is the join (Service).
type Redeemer interface {
	Redeem(ctx context.Context, req apigen.JoinRequest) (apigen.JoinAnswer, error)
}

// Site is the page and its redeem. The public and the private side each have one (Sites).
type Site struct {
	join    Redeemer
	page    []byte
	log     *slog.Logger
	slots   chan struct{}
	refused bucket
}

// Sites makes both sides. Each has a Service of its own, and with it its own turns at the database, so
// that the internet cannot use up the private side's. On the public side the holders of a right download
// key can still take each other's: all its streams, for as long as the ingress session lets a slow body.
func Sites(tokens Tokens, network Network, privateOrigin, publicOrigin string, log *slog.Logger) (public, private *Site) {
	side := func() *Site {
		return NewSite(NewService(tokens, network, privateOrigin, log), publicOrigin, log)
	}
	return side(), side()
}

// NewSite makes a side. publicOrigin is where the downloads are, https://<public host>, or "" without
// a public host: the page then offers none.
func NewSite(join Redeemer, publicOrigin string, log *slog.Logger) *Site {
	cfg, _ := json.Marshal(map[string]string{"downloads": publicOrigin})
	page := strings.NewReplacer("{{CONFIG}}", string(cfg), "{{QRCODE}}", qrcodeJS).Replace(pageTemplate)
	return &Site{join: join, page: []byte(page), log: log, slots: make(chan struct{}, redeemSlots),
		refused: bucket{rate: refusalsPerSec, burst: refusalBurst}}
}

// Public is everything that the internet reaches of the idp: the page and its redeem. It is a switch
// and not a mux, so that nothing can be registered here and no pattern matches more than it says.
func (s *Site) Public() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer s.recovered(w, r)
		headers(w)
		read := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch r.URL.Path {
		// Without the slash too, and no redirect: the ingress takes the download key out of the request,
		// so the Location could not have it, and the ingress would refuse the next request.
		case PublicPrefix, PublicPrefix + "/":
			if !read {
				notAllowed(w, "GET, HEAD")
				return
			}
			s.servePage(w, r)
		case PublicPrefix + "/redeem":
			// The ingress sandboxes the page, so its own request comes from the origin "null". No
			// cookie and no header of a session is read here.
			w.Header().Set("Access-Control-Allow-Origin", "*")
			switch r.Method {
			case http.MethodOptions:
				w.Header().Set("Access-Control-Allow-Methods", "POST")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
			case http.MethodPost:
				s.redeem(w, r)
			default:
				notAllowed(w, "POST, OPTIONS")
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

// Page is the page on the private side.
func (s *Site) Page(w http.ResponseWriter, r *http.Request) {
	headers(w)
	// With no-referrer the page's own POST may say "Origin: null", which the idp refuses.
	w.Header().Set("Referrer-Policy", "same-origin")
	// It shares its origin with the sign-in. The ingress sets a policy of its own on the public side.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
		"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	s.servePage(w, r)
}

// Redeem is the join on the private side.
func (s *Site) Redeem(w http.ResponseWriter, r *http.Request) {
	defer s.recovered(w, r)
	headers(w)
	s.redeem(w, r)
}

func (s *Site) servePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(s.page)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(s.page)
	}
}

func (s *Site) redeem(w http.ResponseWriter, r *http.Request) {
	// The body first: a slow one holds no slot.
	var req apigen.JoinRequest
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRedeemBytes)).Decode(&req)
	if errors.As(err, new(*http.MaxBytesError)) {
		answer(w, &Refusal{http.StatusRequestEntityTooLarge, "too-large", "The request is larger than 4 KiB."})
		return
	}
	if kind, _, perr := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || perr != nil || kind != "application/json" {
		answer(w, badRequest("The body has to be JSON with token, publicKey and name."))
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		answer(w, tryAgain)
		return
	}
	out, err := s.join.Redeem(r.Context(), req)
	if err != nil {
		if errors.Is(err, refusedToken) && !s.refused.take(time.Now()) {
			err = &Refusal{http.StatusTooManyRequests, "try-again", "Too many tokens were refused. Try again in a few seconds."}
		}
		answer(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func headers(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func notAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	w.WriteHeader(http.StatusMethodNotAllowed)
}

// answer writes a refusal. An error that is none says nothing of itself.
func answer(w http.ResponseWriter, err error) {
	refusal := tryAgain
	errors.As(err, &refusal)
	if refusal.Status == http.StatusServiceUnavailable || refusal.Status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, refusal.Status, apigen.JoinRefusal{Code: refusal.Code, Message: refusal.Message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	raw, err := json.Marshal(body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// recovered keeps a fault here from ending the process, which signs people in.
func (s *Site) recovered(w http.ResponseWriter, r *http.Request) {
	switch p := recover(); p {
	case nil:
	case http.ErrAbortHandler:
		panic(p)
	default:
		s.log.Error("a request to connect a device panicked", "path", r.URL.Path, "panic", p, "stack", string(debug.Stack()))
		answer(w, tryAgain)
	}
}

// bucket limits the refused tokens. A right token never asks it, so nobody is locked out by the wrong
// ones of others.
type bucket struct {
	rate, burst float64

	mu    sync.Mutex
	spent float64
	at    time.Time
}

func (b *bucket) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.at.IsZero() {
		b.spent = max(0, b.spent-b.rate*now.Sub(b.at).Seconds())
	}
	b.at = now
	if b.spent+1 > b.burst {
		return false
	}
	b.spent++
	return true
}
