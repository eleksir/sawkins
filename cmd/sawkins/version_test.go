package main

import "testing"

// TestFormatVersion covers the version rules: strip the v tag prefix, report
// 1-dev when HEAD is untagged, and append -dirty when the tree is not clean.
func TestFormatVersion(t *testing.T) {
	tests := []struct {
		name   string
		tag    string
		status string
		want   string
	}{
		{name: "tagged commit", tag: "v1.0.0", status: "", want: "1.0.0"},
		{name: "tagged commit patch", tag: "v1.2.3", status: "", want: "1.2.3"},
		{name: "untagged commit", tag: "", status: "", want: "1-dev"},
		{name: "tagged dirty tree", tag: "v1.2.3", status: " M cmd/sawkins/main.go\n", want: "1.2.3-dirty"},
		{name: "untagged dirty tree", tag: "", status: "?? notes.txt\n", want: "1-dev-dirty"},
		{name: "tag without v prefix", tag: "2.3.4", status: "", want: "2.3.4"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatVersion(tc.tag, tc.status); got != tc.want {
				t.Fatalf("formatVersion(%q, %q) = %q, want %q", tc.tag, tc.status, got, tc.want)
			}
		})
	}
}

// TestBuildVersionPrefersInjected guards the Makefile contract: a version
// injected with -ldflags must be reported verbatim, without consulting git.
func TestBuildVersionPrefersInjected(t *testing.T) {
	prev := version

	version = "9.9.9-injected"

	t.Cleanup(func() {
		version = prev
	})

	if got := buildVersion(); got != "9.9.9-injected" {
		t.Fatalf("buildVersion() = %q, want the injected version", got)
	}
}
