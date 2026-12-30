package main

// The HTTP part of a custom scanner for Packstation, see api/scanner.yaml. You don't need to change this file.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Errors that the engine can return. The worker counts all others as a failed scan, and pauses before the next file.
var (
	ErrNoTests   = errors.New("no own test files")               // only for Tests: the worker uses the EICAR test file
	ErrNotReady  = errors.New("the scanner is loading or busy")  // the worker sends the file again later
	ErrTimeLimit = errors.New("the scan reached the time limit") // of the scanner itself
)

// Version is what the engine scans with.
type Version struct {
	Engine        string     `json:"engine_version"`
	Signatures    string     `json:"signature_version,omitempty"`
	SignatureTime *time.Time `json:"signature_time,omitempty"`
}

// Result is what the engine says about a file. Use Clean, Malicious, Suspicious, Unknown and Unsupported.
type Result struct {
	Verdict  string    `json:"verdict"`
	Bytes    int64     `json:"bytes"` // the server sets it
	Findings []Finding `json:"findings,omitempty"`
	Gaps     []string  `json:"coverage_gaps,omitempty"`
}

// Finding is something that the engine found.
type Finding struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// Test is a test file with the verdict that the engine must give, for example "SUSPICIOUS".
type Test struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
	Verdict string `json:"verdict"`
}

// Clean means that the engine looked at all of the file and found nothing.
func Clean() Result { return Result{Verdict: "CLEAN"} }

// Malicious means malware. Packstation deletes the file by default.
func Malicious(names ...string) Result { return Result{Verdict: "MALICIOUS", Findings: malware(names)} }

// Suspicious means that the engine isn't sure. The policy decides.
func Suspicious(names ...string) Result {
	return Result{Verdict: "SUSPICIOUS", Findings: malware(names)}
}

// Unknown means that the engine did not look at all of the file. A gap says what it left out, for example "Encrypted content".
func Unknown(gaps ...string) Result { return Result{Verdict: "UNKNOWN", Gaps: gaps} }

// Unsupported means that the engine recognized the format and doesn't check it, for example "Windows installer". Not for archives.
func Unsupported(format string) Result {
	return Result{Verdict: "UNSUPPORTED", Gaps: []string{format}}
}

func malware(names []string) (all []Finding) {
	for _, name := range names {
		all = append(all, Finding{"malware", name})
	}
	return all
}

// counter counts the bytes that the engine reads.
type counter struct {
	io.Reader
	n int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.n += int64(n)
	return n, err
}

func handler(e *Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/version", func(w http.ResponseWriter, _ *http.Request) {
		v, err := e.Version()
		respond(w, v, err)
	})
	mux.HandleFunc("GET /v1/tests", func(w http.ResponseWriter, _ *http.Request) {
		tests, err := e.Tests()
		respond(w, map[string][]Test{"tests": tests}, err)
	})
	mux.HandleFunc("POST /v1/scan", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 {
			http.Error(w, "Content-Length is missing", http.StatusLengthRequired)
			return
		}
		file := &counter{Reader: r.Body}
		result, err := e.Scan(r.Context(), file, r.ContentLength)
		result.Bytes = file.n
		// The worker only reads the response when it has sent the whole file.
		if _, lost := io.Copy(io.Discard, r.Body); lost != nil || r.Context().Err() != nil {
			panic(http.ErrAbortHandler) // the worker closed the connection, so it doesn't need the result
		}
		respond(w, result, err)
	})
	return mux
}

func respond(w http.ResponseWriter, body any, err error) {
	status := http.StatusOK
	switch {
	case errors.Is(err, ErrNoTests):
		status = http.StatusNotFound
	case errors.Is(err, ErrNotReady):
		status = http.StatusServiceUnavailable
	case errors.Is(err, ErrTimeLimit):
		status = http.StatusGatewayTimeout
	case err != nil:
		status = http.StatusInternalServerError
	}
	if err != nil {
		log.Printf("status %d: %v", status, err)
		body = map[string]string{"error": err.Error()}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body) // an error means that the worker is not there any more
}

// serve listens on the port in PORT, by default 8000.
func serve(e *Engine) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	server := &http.Server{Addr: ":" + cmp.Or(os.Getenv("PORT"), "8000"), Handler: handler(e), ReadHeaderTimeout: 10 * time.Second}
	ended := make(chan error, 1)
	go func() {
		<-ctx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second) // running scans can finish
		defer cancel()
		ended <- server.Shutdown(ctx)
	}()
	log.Printf("listening on %s", server.Addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-ended
}
