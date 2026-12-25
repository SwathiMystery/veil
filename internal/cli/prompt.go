package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// termIsTTY reports whether stdin is a terminal we can prompt on.
func (a *app) termIsTTY() bool {
	f, ok := a.stdin.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// termPassword reads a password without echo from the terminal.
func (a *app) termPassword(prompt string) ([]byte, error) {
	f, ok := a.stdin.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("a terminal is needed to prompt for a password")
	}
	fmt.Fprint(a.stderr, prompt)
	pw, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(a.stderr)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	return pw, nil
}

// termLine reads one visible line from stdin (recovery keys, codes).
func (a *app) termLine(prompt string) (string, error) {
	fmt.Fprint(a.stderr, prompt)
	r := bufio.NewReader(a.stdin)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// promptNewPassword asks for a password twice and checks the two match.
func (a *app) promptNewPassword(label string) ([]byte, error) {
	for {
		p1, err := a.readPassword(label + ": ")
		if err != nil {
			return nil, err
		}
		if len(p1) < 8 {
			zero(p1)
			fmt.Fprintln(a.stderr, "Use at least 8 characters.")
			if !a.isTTY() {
				return nil, errors.New("password too short")
			}
			continue
		}
		p2, err := a.readPassword(label + " (again): ")
		if err != nil {
			zero(p1)
			return nil, err
		}
		if string(p1) == string(p2) {
			zero(p2)
			return p1, nil
		}
		zero(p1)
		zero(p2)
		fmt.Fprintln(a.stderr, "The passwords do not match.")
		if !a.isTTY() {
			return nil, errors.New("passwords do not match")
		}
	}
}

// readPasswordFile reads the first line of a file as a password, for
// unattended init (--password-file).
func readPasswordFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("password file: %w", err)
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimRight(line, "\r")
	if line == "" {
		return nil, errors.New("password file is empty")
	}
	return []byte(line), nil
}
