// Command scanner is your scanner. This example only finds the EICAR test file: replace the type Engine.
package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
)

var (
	// In two parts, so that virus scanners leave this file alone.
	eicar    = []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$` + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
	zip      = []byte("PK\x03\x04") // also Office documents. It can start behind other data.
	archives = [][]byte{{0x1f, 0x8b}, []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!"), []byte("BZh"), []byte("\xfd7zXZ"), {0x28, 0xb5, 0x2f, 0xfd}, []byte("%PDF")}
)

// Engine is the scanner.
type Engine struct{}

// Version returns what the engine scans with. Change it only when the engine or its signatures change. Without SignatureTime,
// set maxSignatureAge to any in the policy.
func (*Engine) Version() (Version, error) { return Version{Engine: "example"}, nil }

// Tests is for scanners that don't look for malware, or for more than that. Return files that the engine knows, such as
// []Test{{"card-number", []byte("Card 4111 1111 1111 1111"), "SUSPICIOUS"}}.
func (*Engine) Tests() ([]Test, error) { return nil, ErrNoTests }

// Scan looks at a file. It can have several GB, so this reads it in parts. If your engine needs a path, copy the file to
// one from os.CreateTemp first. The context ends when the worker doesn't need the result any more.
func (*Engine) Scan(_ context.Context, file io.Reader, _ int64) (Result, error) {
	buf := make([]byte, len(eicar)+1<<20)
	kept, first, virus, archive := 0, true, false, false
	for {
		n, err := io.ReadFull(file, buf[kept:])
		text := buf[:kept+n] // with the end of the part before: a match can be in both
		virus = virus || bytes.Contains(text, eicar)
		archive = archive || bytes.Contains(text, zip)
		for _, start := range archives {
			archive = archive || first && bytes.HasPrefix(text, start)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return Result{}, err
		}
		first, kept = false, copy(buf, text[len(text)-len(eicar):])
	}
	switch {
	case virus:
		return Malicious("EICAR test file"), nil
	case archive:
		return Unknown("An archive or a document that the example can't open"), nil
	}
	return Clean(), nil
}

func main() {
	if err := serve(&Engine{}); err != nil {
		log.Fatal(err)
	}
}
