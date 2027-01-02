// SPDX-License-Identifier: MIT

package trace

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-modbus-trace/model"
	"github.com/otfabric/go-modbus-trace/trace/tracetest"
)

// Callback isolation rows (otfabric/engineering standards/concurrency.md,
// C1 to C12; docs/TESTING.md section 3c). Every callback runs synchronously
// on the goroutine of its pass, so the rows that apply are C10 (a callback
// that panics or calls runtime.Goexit) and the reentrancy rows C2 and C3,
// which TestCallbacksUseTheFile covers.

// callbackTrace is one connection with a handshake, three transactions, a
// lost response (a gap and a resync) and a close: every kind of event the
// tests make the sink fail at.
func callbackTrace(t *testing.T) []byte {
	t.Helper()
	data, _ := build(t, tracetest.Options{}, func(b *tracetest.Builder) {
		c := b.Conn(tracetest.ConnOptions{})
		c.Request(1, 1, rd3)
		c.Response(1, 1, resp3(1))
		c.Request(2, 1, rd3)
		c.Write(tracetest.ToClient, tracetest.WriteOpts{Lose: []int{0}}, tracetest.Frame{TID: 2, Unit: 1, PDU: resp3(2)})
		c.Request(3, 1, rd3)
		c.Response(3, 1, resp3(3))
		c.Close()
	})
	return data
}

func eventJSON(t *testing.T, e *model.Event) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestC10SinkPanicLosesOnlyItsEvent: a sink that panics once, at a
// connection's conn.open, at a transaction or at a gap, loses that one event.
// Every other event is the same as in a clean pass, and the summary counts
// one internal error that names the sink, reported in a note at the end of
// the pass as every internal error is. (MBT-1: a panic at conn.open used
// to leave the connection without its scan state, so every later packet of
// it was an internal error.)
func TestC10SinkPanicLosesOnlyItsEvent(t *testing.T) {
	data := callbackTrace(t)
	var clean []string
	cleanSum, err := Analyze(context.Background(), OpenReader(strings.NewReader(string(data))), Options{}, SinkFunc(func(e *model.Event) error {
		clean = append(clean, eventJSON(t, e))
		return nil
	}))
	if err != nil || cleanSum.InternalErrorCount != 0 {
		t.Fatalf("clean pass: %v, %d internal errors", err, cleanSum.InternalErrorCount)
	}
	for _, kind := range []string{model.KindConnOpen, model.KindTxn, model.KindGap} {
		t.Run(kind, func(t *testing.T) {
			var got []string
			lost := -1
			sum, err := Analyze(context.Background(), OpenReader(strings.NewReader(string(data))), Options{}, SinkFunc(func(e *model.Event) error {
				if lost < 0 && e.Kind == kind {
					lost = int(e.Seq) - 1
					panic("the sink fails at " + kind)
				}
				got = append(got, eventJSON(t, e))
				return nil
			}))
			if err != nil {
				t.Fatalf("Analyze = %v, want no error for a contained panic", err)
			}
			if lost < 0 {
				t.Fatalf("no %s event in the trace", kind)
			}
			if sum.InternalErrorCount != 1 {
				t.Errorf("%d internal errors %+v, want one", sum.InternalErrorCount, sum.InternalErrors)
			}
			// The pass reports each internal error as a note at its end
			// (trace.note, code internal_error), after the other events.
			var notes []string
			for len(got) > 0 && strings.Contains(got[len(got)-1], `"code":"internal_error"`) {
				notes = append(notes, got[len(got)-1])
				got = got[:len(got)-1]
			}
			want := append(append([]string{}, clean[:lost]...), clean[lost+1:]...)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("events after a sink panic at %s:\n got:\n%s\n want (clean pass without event %d):\n%s",
					kind, strings.Join(got, "\n"), lost+1, strings.Join(want, "\n"))
			}
			const msg = "sink: the sink fails at "
			if len(sum.InternalErrors) != 1 || sum.InternalErrors[0].Message != msg+kind ||
				len(notes) != 1 || !strings.Contains(notes[0], `"text":"`+msg+kind+`"`) {
				t.Errorf("internal errors %+v, notes %v: want one naming the sink", sum.InternalErrors, notes)
			}
			if sum.Transactions[model.StatusOK] != cleanSum.Transactions[model.StatusOK] || sum.Packets != cleanSum.Packets {
				t.Errorf("summary: %d ok transactions of %d packets, want %d of %d",
					sum.Transactions[model.StatusOK], sum.Packets, cleanSum.Transactions[model.StatusOK], cleanSum.Packets)
			}
		})
	}
}

// countInputs replaces openInput for one test and returns the number of
// input files opened and not yet closed.
func countInputs(t *testing.T) func() int64 {
	t.Helper()
	var open atomic.Int64
	orig := openInput
	openInput = func(path string) (io.ReadCloser, error) {
		rc, err := orig(path)
		if err != nil {
			return nil, err
		}
		open.Add(1)
		return &countedInput{ReadCloser: rc, open: &open}, nil
	}
	t.Cleanup(func() { openInput = orig })
	return open.Load
}

type countedInput struct {
	io.ReadCloser
	open *atomic.Int64
	once sync.Once
}

func (c *countedInput) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.ReadCloser.Close()
}

// onGoroutine runs fn on a goroutine of its own, as a pass's caller would,
// and reports whether fn returned, panicked (with the value) or ended with
// runtime.Goexit.
func onGoroutine(t *testing.T, fn func()) (returned bool, panicked any) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { panicked = recover() }()
		fn()
		returned = true
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass did not end")
	}
	return returned, panicked
}

// TestC10CallbackFailureClosesTheInput: whatever a callback does, the input
// file of the pass is closed when the pass ends (MBT-2). FirstPacket and
// Progress panics are contained like a sink's; a Walk callback's panic
// reaches the caller; runtime.Goexit ends the pass's goroutine.
func TestC10CallbackFailureClosesTheInput(t *testing.T) {
	data := callbackTrace(t)
	goexit := func() { runtime.Goexit() }
	boom := func() { panic("callback fails") }
	cases := []struct {
		name     string
		pass     func(f *File) (*FileSummary, error)
		fail     func()
		returned bool   // the pass returns
		message  string // the internal error recorded, when it returns
	}{
		{name: "sink Goexit", fail: goexit},
		{name: "FirstPacket panic", fail: boom, returned: true, message: "FirstPacket: callback fails"},
		{name: "FirstPacket Goexit", fail: goexit},
		{name: "Progress panic", fail: boom, returned: true, message: "Progress: callback fails"},
		{name: "Progress Goexit", fail: goexit},
		{name: "Walk panic", fail: boom},
		{name: "Walk Goexit", fail: goexit},
	}
	// Progress comes every 4 MiB of input: its trace carries one call. The
	// volume is UDP, since TCP payload of any port is framed byte by byte, which
	// takes seconds under the race detector with coverage of every package.
	big, _ := build(t, tracetest.Options{}, func(b *tracetest.Builder) {
		client, server := tracetest.MustEndpoint("10.0.0.1:40000"), tracetest.MustEndpoint("10.0.0.2:502")
		for range 5 << 20 / (32 << 10) {
			b.UDP(0, client, server, make([]byte, 32<<10))
		}
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := traceFile(t, data)
			if strings.HasPrefix(tc.name, "Progress") {
				f = traceFile(t, big)
			}
			open := countInputs(t)
			var (
				sum *FileSummary
				err error
			)
			returned, panicked := onGoroutine(t, func() {
				ctx := context.Background()
				switch {
				case strings.HasPrefix(tc.name, "sink"):
					sum, err = Analyze(ctx, f, Options{}, SinkFunc(func(*model.Event) error { tc.fail(); return nil }))
				case strings.HasPrefix(tc.name, "FirstPacket"):
					sum, err = Analyze(ctx, f, Options{FirstPacket: func(time.Time) { tc.fail() }}, SinkFunc(func(*model.Event) error { return nil }))
				case strings.HasPrefix(tc.name, "Progress"):
					sum, _, err = Scan(ctx, f, ScanOptions{Progress: func(int64, int64) { tc.fail() }})
				default:
					err = Walk(ctx, f, ScanOptions{}, func(*RawPacket) error { tc.fail(); return nil })
				}
			})
			if n := open(); n != 0 {
				t.Errorf("%d input files left open", n)
			}
			if returned != tc.returned {
				t.Fatalf("the pass returned: %v (panic %v), want %v", returned, panicked, tc.returned)
			}
			if !tc.returned {
				if strings.HasSuffix(tc.name, "panic") && panicked != "callback fails" {
					t.Errorf("panic %v reached the caller, want the callback's", panicked)
				}
				return
			}
			if err != nil || sum.InternalErrorCount != 1 || sum.InternalErrors[0].Message != tc.message {
				t.Errorf("pass = %v, internal errors %+v, want one %q", err, sum.InternalErrors, tc.message)
			}
		})
	}
}

// TestC10SinkErrorStillStops: containing a panic does not swallow an error:
// a sink's error stops the pass and is returned, with the input closed.
func TestC10SinkErrorStillStops(t *testing.T) {
	f := traceFile(t, callbackTrace(t))
	open := countInputs(t)
	stop := errors.New("stop")
	n := 0
	_, err := Analyze(context.Background(), f, Options{}, SinkFunc(func(*model.Event) error { n++; return stop }))
	if !errors.Is(err, stop) || n != 1 || open() != 0 {
		t.Errorf("Analyze = %v after %d events, %d inputs open; want the sink's error after one, none open", err, n, open())
	}
}

// TestGuardRecordsALibraryPanic: a panic of the library's own decoding is
// still recorded as an internal error of its frame, without a callback name.
func TestGuardRecordsALibraryPanic(t *testing.T) {
	sc := &scanner{sum: &FileSummary{}}
	sc.guard(7, func() { panic("decoder bug") })
	if sc.sum.InternalErrorCount != 1 || sc.sum.InternalErrors[0] != (InternalError{Frame: 7, Message: "decoder bug"}) {
		t.Errorf("internal errors: %d %+v", sc.sum.InternalErrorCount, sc.sum.InternalErrors)
	}
}

// TestPassInputErrors: an input that cannot be opened or read as a trace
// ends the pass with the error, naming the input when there are several,
// and leaves no input open.
func TestPassInputErrors(t *testing.T) {
	data := callbackTrace(t)
	dir := t.TempDir()
	good, bad := dir+"/good.pcap", dir+"/bad.pcap"
	if err := os.WriteFile(good, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("not a trace at all, not even close"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFiles(good, bad)
	if err != nil {
		t.Fatal(err)
	}
	open := countInputs(t)
	if _, _, err := Scan(context.Background(), f, ScanOptions{}); !errors.Is(err, ErrFormat) || !strings.Contains(err.Error(), "bad.pcap") {
		t.Errorf("Scan of a second input that is no trace = %v, want ErrFormat naming it", err)
	}
	if n := open(); n != 0 {
		t.Errorf("%d input files left open", n)
	}
	// A stream is read by one pass: the second Walk cannot open it.
	s := OpenReader(strings.NewReader(string(data)))
	if err := Walk(context.Background(), s, ScanOptions{}, func(*RawPacket) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := Walk(context.Background(), s, ScanOptions{}, func(*RawPacket) error { return nil }); !errors.Is(err, ErrConsumed) {
		t.Errorf("second Walk of a stream = %v, want ErrConsumed", err)
	}
}
