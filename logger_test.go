package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-integrations-golib/telemetry"
)

type loggerFailingWriter struct{}

func (loggerFailingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestNewLoggerNotExportingWritesTextAtInfo(t *testing.T) {
	var buf bytes.Buffer
	log := newLogger("qits-idp", false, &buf)
	if _, fan := log.Handler().(*fanoutHandler); fan {
		t.Fatal("a non-exporting logger must not fan out")
	}
	log.Debug("hidden")
	log.Info("hello", "k", "v")
	log.Error("boom")
	out := buf.String()
	if strings.Contains(out, "hidden") {
		t.Errorf("debug leaked: %q", out)
	}
	for _, want := range []string{"level=INFO", "msg=hello", "k=v", "level=ERROR", "msg=boom"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %q", want, out)
		}
	}
}

func TestNewLoggerExportingWritesTextAndForwardsToOTLP(t *testing.T) {
	var logPosts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/logs") {
			logPosts.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shutdown, err := telemetry.Setup(context.Background(), telemetry.Options{Endpoint: srv.URL, MetricInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	log := newLogger("qits-idp-test", true, &buf)
	if _, fan := log.Handler().(*fanoutHandler); !fan {
		t.Fatal("an exporting logger must fan out")
	}
	log.Info("exported line", "k", "v")
	if !strings.Contains(buf.String(), "msg=\"exported line\"") {
		t.Errorf("text side lacks the record: %q", buf.String())
	}
	if err := shutdown(context.Background()); err != nil {
		t.Logf("shutdown: %v", err)
	}
	if logPosts.Load() == 0 {
		t.Error("record never reached the OTLP /v1/logs endpoint")
	}
}

// loggerStubHandler records what a fanout child saw.
type loggerStubHandler struct {
	min    slog.Level
	err    error
	groups []string
	attrs  []slog.Attr
	got    *[]slog.Record
}

func (s *loggerStubHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= s.min }
func (s *loggerStubHandler) Handle(_ context.Context, r slog.Record) error {
	*s.got = append(*s.got, r)
	return s.err
}
func (s *loggerStubHandler) WithAttrs(a []slog.Attr) slog.Handler {
	c := *s
	c.attrs = append(append([]slog.Attr{}, s.attrs...), a...)
	return &c
}
func (s *loggerStubHandler) WithGroup(n string) slog.Handler {
	c := *s
	c.groups = append(append([]string{}, s.groups...), n)
	return &c
}

func TestFanoutHandlerEnabledIsAnyChild(t *testing.T) {
	var sink []slog.Record
	f := &fanoutHandler{handlers: []slog.Handler{
		&loggerStubHandler{min: slog.LevelError, got: &sink},
		&loggerStubHandler{min: slog.LevelWarn, got: &sink},
	}}
	ctx := context.Background()
	if f.Enabled(ctx, slog.LevelInfo) {
		t.Error("info enabled though no child takes it")
	}
	if !f.Enabled(ctx, slog.LevelWarn) || !f.Enabled(ctx, slog.LevelError) {
		t.Error("warn/error must be enabled by at least one child")
	}
	if (&fanoutHandler{}).Enabled(ctx, slog.LevelError) {
		t.Error("an empty fanout enables nothing")
	}
}

func TestFanoutHandlerHandleSkipsDisabledAndReportsFirstError(t *testing.T) {
	var a, b, c []slog.Record
	errA, errB := errors.New("a failed"), errors.New("b failed")
	f := &fanoutHandler{handlers: []slog.Handler{
		&loggerStubHandler{min: slog.LevelInfo, err: errA, got: &a},
		&loggerStubHandler{min: slog.LevelError, got: &c}, // disabled for warn
		&loggerStubHandler{min: slog.LevelInfo, err: errB, got: &b},
	}}
	rec := slog.NewRecord(time.Now(), slog.LevelWarn, "m", 0)
	err := f.Handle(context.Background(), rec)
	if !errors.Is(err, errA) {
		t.Errorf("err = %v, want the first child's", err)
	}
	if len(a) != 1 || len(b) != 1 {
		t.Errorf("enabled children must all see the record, even after an error: %d %d", len(a), len(b))
	}
	if len(c) != 0 {
		t.Error("a disabled child must not be handled")
	}

	ok := &fanoutHandler{handlers: []slog.Handler{&loggerStubHandler{min: slog.LevelInfo, got: &a}}}
	if err := ok.Handle(context.Background(), rec); err != nil {
		t.Errorf("no error expected: %v", err)
	}
}

func TestFanoutHandlerSurfacesWriterFailure(t *testing.T) {
	log := newLogger("x", false, loggerFailingWriter{})
	// slog drops handler errors; call the handler directly to see them.
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "m", 0)
	if err := log.Handler().Handle(context.Background(), rec); err == nil {
		t.Error("a failing writer must surface")
	}
	f := &fanoutHandler{handlers: []slog.Handler{log.Handler()}}
	if err := f.Handle(context.Background(), rec); err == nil {
		t.Error("fanout must surface the child's failure")
	}
}

func TestFanoutHandlerWithAttrsAndGroupReachEveryChild(t *testing.T) {
	var s1, s2 []slog.Record
	h1 := &loggerStubHandler{min: slog.LevelInfo, got: &s1}
	h2 := &loggerStubHandler{min: slog.LevelInfo, got: &s2}
	f := &fanoutHandler{handlers: []slog.Handler{h1, h2}}

	withAttrs, ok := f.WithAttrs([]slog.Attr{slog.String("k", "v")}).(*fanoutHandler)
	if !ok || len(withAttrs.handlers) != 2 {
		t.Fatalf("WithAttrs = %#v", withAttrs)
	}
	for i, h := range withAttrs.handlers {
		st := h.(*loggerStubHandler)
		if len(st.attrs) != 1 || st.attrs[0].Key != "k" {
			t.Errorf("child %d attrs = %v", i, st.attrs)
		}
	}
	if len(h1.attrs) != 0 {
		t.Error("the original handler must be left untouched")
	}

	withGroup, ok := f.WithGroup("g").(*fanoutHandler)
	if !ok || len(withGroup.handlers) != 2 {
		t.Fatalf("WithGroup = %#v", withGroup)
	}
	for i, h := range withGroup.handlers {
		st := h.(*loggerStubHandler)
		if len(st.groups) != 1 || st.groups[0] != "g" {
			t.Errorf("child %d groups = %v", i, st.groups)
		}
	}
}
