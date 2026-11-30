package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestFoundationCLI(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--help"}, 0, "M0 foundation"},
		{nil, 2, "--help"},
		{[]string{"apply"}, 2, "--help"},
		{[]string{"--help", "apply"}, 2, "--help"},
	} {
		var output bytes.Buffer
		if code := run(tc.args, &output); code != tc.code || !strings.Contains(output.String(), tc.want) {
			t.Errorf("run(%q) returned %d, output %q", tc.args, code, output.String())
		}
	}
}

func TestFailedOutput(t *testing.T) {
	reader, writer := io.Pipe()
	reader.Close()
	defer writer.Close()
	if code := run([]string{"--help"}, writer); code != 1 {
		t.Errorf("writing help to a closed pipe returned %d, want 1", code)
	}
}
