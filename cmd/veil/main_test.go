package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/SwathiMystery/veil/internal/cli"
)

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-version"} {
		var out bytes.Buffer
		if code := run([]string{arg}, &out); code != 0 || !strings.HasPrefix(out.String(), "veil ") {
			t.Fatalf("%s: code %d out %q", arg, code, out.String())
		}
	}
}

// TestDispatchToCLI checks that everything but version, including help,
// the empty command line and unknown flags, reaches cli.Run unchanged, and
// that the server composition root is attached before it does.
func TestDispatchToCLI(t *testing.T) {
	old, oldWire := cli.Run, cli.Wire
	defer func() { cli.Run, cli.Wire = old, oldWire }()
	cli.Wire = nil
	var got []string
	cli.Run = func(args []string) int { got = args; return 7 }
	for _, args := range [][]string{
		{"serve", "--listen", ":1"},
		{"help"},
		{"-h"},
		{"--bogus"},
		{},
		{"--json", "version"},
	} {
		got = nil
		var out bytes.Buffer
		if code := run(args, &out); code != 7 {
			t.Fatalf("%v: code = %d", args, code)
		}
		if strings.Join(got, " ") != strings.Join(args, " ") {
			t.Fatalf("%v: args = %v", args, got)
		}
		if out.Len() != 0 {
			t.Fatalf("%v: main wrote %q", args, out.String())
		}
	}
	if cli.Wire == nil {
		t.Fatal("app.Install did not attach the server wiring")
	}
}
