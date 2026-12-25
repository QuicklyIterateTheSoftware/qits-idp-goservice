package contracts_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-idp-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

type goldenIndex struct {
	States []goldenState `json:"states"`
}

type goldenState struct {
	Name       string            `json:"name"`
	Slug       string            `json:"slug"`
	Params     map[string]string `json:"params"`
	Operations []goldenOp        `json:"operations"`
}

type goldenOp struct {
	OperationID string            `json:"operationId"`
	Method      string            `json:"method"`
	Path        string            `json:"path"`
	Headers     map[string]string `json:"headers"`
	Query       map[string]string `json:"query"`
	Body        json.RawMessage   `json:"body"`
	Form        map[string]string `json:"form"`
	Status      int               `json:"status"`
	File        string            `json:"file"`
}

var reTemplateParam = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

func substituteParams(s string, params map[string]string) string {
	return reTemplateParam.ReplaceAllStringFunc(s, func(m string) string {
		key := m[1 : len(m)-1]
		if v, ok := params[key]; ok {
			return v
		}
		return m
	})
}

func TestGoldenMasters(t *testing.T) {
	env, s := start(t)
	allStates := s.all()

	rawIdx, err := os.ReadFile(filepath.Join("..", "..", "golden-masters", "index.json"))
	if err != nil {
		t.Fatalf("read golden-masters/index.json: %v", err)
	}
	var idx goldenIndex
	if err := json.Unmarshal(rawIdx, &idx); err != nil {
		t.Fatalf("parse index.json: %v", err)
	}

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	replayed := 0
	for _, gs := range idx.States {
		setupFn, ok := allStates[gs.Name]
		if !ok {
			t.Errorf("missing Go provider state handler for %q", gs.Name)
			continue
		}
		for _, op := range gs.Operations {
			replayed++
			name := gs.Slug + "/" + op.OperationID
			t.Run(name, func(t *testing.T) {
				res := setupFn(nil)
				reqPath := substituteParams(op.Path, res.params)
				fullURL := env.URL + reqPath
				if len(op.Query) > 0 {
					vals := url.Values{}
					for k, v := range op.Query {
						vals.Set(k, substituteParams(v, res.params))
					}
					fullURL += "?" + vals.Encode()
				}

				var (
					bodyReader  io.Reader
					contentType string
				)
				if len(op.Form) > 0 {
					vals := url.Values{}
					for k, v := range op.Form {
						vals.Set(k, substituteParams(v, res.params))
					}
					bodyReader = strings.NewReader(vals.Encode())
					contentType = "application/x-www-form-urlencoded"
				} else if len(op.Body) > 0 && string(op.Body) != "null" {
					var rawStr string
					if err := json.Unmarshal(op.Body, &rawStr); err == nil {
						bodyReader = strings.NewReader(substituteParams(rawStr, res.params))
					} else {
						bodyReader = bytes.NewReader([]byte(substituteParams(string(op.Body), res.params)))
						contentType = "application/json"
					}
				}

				req, err := http.NewRequest(op.Method, fullURL, bodyReader)
				if err != nil {
					t.Fatalf("build request: %v", err)
				}
				if contentType != "" {
					req.Header.Set("Content-Type", contentType)
				}
				for hk, hv := range op.Headers {
					req.Header.Set(hk, substituteParams(hv, res.params))
				}
				// Satisfy BrowserOriginGate for mutating requests carrying browser cookies.
				if req.Header.Get("Cookie") != "" && req.Header.Get("Origin") == "" &&
					(op.Method == http.MethodPost || op.Method == http.MethodPut || op.Method == http.MethodDelete) {
					req.Header.Set("Origin", env.Cfg.CanonicalOrigin())
				}

				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("do request %s %s: %v", op.Method, reqPath, err)
				}
				respBody, _ := io.ReadAll(resp.Body)
				resp.Body.Close()

				if resp.StatusCode != op.Status {
					t.Fatalf("%s %s: status = %d, want %d; body = %s",
						op.Method, reqPath, resp.StatusCode, op.Status, string(respBody))
				}

				if op.File != "" {
					wantRaw, err := os.ReadFile(filepath.Join("..", "..", "golden-masters", op.File))
					if err != nil {
						t.Fatalf("read golden file %s: %v", op.File, err)
					}
					var wantVal, gotVal any
					if err := json.Unmarshal(wantRaw, &wantVal); err != nil {
						t.Fatalf("parse golden json: %v", err)
					}
					if err := json.Unmarshal(respBody, &gotVal); err != nil {
						t.Fatalf("parse response json: %v (raw: %s)", err, string(respBody))
					}
					compareShape(t, "$", wantVal, gotVal)
				}
			})
		}
	}
	if replayed == 0 {
		t.Fatal("replayed 0 golden masters")
	}
	t.Logf("replayed %d golden master interactions across %d states", replayed, len(idx.States))
}

// TestGoldenEvents records the events the golden masters' requests publish, and
// holds them to the recording. TestGoldenMasters holds the answers.
func TestGoldenEvents(t *testing.T) {
	env, s := start(t)
	contracts.CheckGoldenMasters(t, golden(env, s))
}

// golden is how the golden masters are replayed for the events they publish:
// by TestGoldenEvents, and by TestConsumerPacts for a consumer that reads one.
func golden(env *testkit.Env, s *states) contracts.GoldenOptions {
	return contracts.GoldenOptions{
		BaseURL:              env.URL,
		Setup:                s.setUp,
		AnswersHeldElsewhere: true,
		// A write with a browser cookie needs the Origin a browser sends. The
		// recorded cookie is set after Prepare, so every write gets one.
		Prepare: func(r *http.Request) {
			if r.Method != http.MethodGet {
				r.Header.Set("Origin", env.Cfg.CanonicalOrigin())
			}
		},
		PublishedEvents: func() []contracts.PublishedEvent {
			var out []contracts.PublishedEvent
			for _, e := range env.Publisher.Take() {
				out = append(out, contracts.PublishedEvent{Name: e.Name, Payload: e.Payload})
			}
			return out
		},
	}
}

func compareShape(t *testing.T, path string, want, got any) {
	t.Helper()
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			t.Errorf("%s: got %T, want JSON object", path, got)
			return
		}
		for k, wv := range w {
			gv, exists := g[k]
			if !exists {
				t.Errorf("%s.%s: missing key in response", path, k)
				continue
			}
			compareShape(t, path+"."+k, wv, gv)
		}
		for k := range g {
			if _, exists := w[k]; !exists {
				t.Errorf("%s.%s: unexpected extra key in response", path, k)
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			t.Errorf("%s: got %T, want JSON array", path, got)
			return
		}
		if len(w) > 0 && len(g) == 0 {
			t.Errorf("%s: got empty array, want at least 1 element", path)
			return
		}
		if len(w) > 0 && len(g) > 0 {
			compareShape(t, path+"[0]", w[0], g[0])
		}
	case string:
		if _, ok := got.(string); !ok {
			t.Errorf("%s: got %T (%v), want string", path, got, got)
		}
	case float64:
		if _, ok := got.(float64); !ok {
			t.Errorf("%s: got %T (%v), want number", path, got, got)
		}
	case bool:
		if _, ok := got.(bool); !ok {
			t.Errorf("%s: got %T (%v), want bool", path, got, got)
		}
	case nil:
		if got != nil {
			t.Errorf("%s: got %v, want null", path, got)
		}
	}
}
