package main

import (
	"context"
	"os/exec"
	"strings"
)

const (
	// gitCommand is the executable used to inspect the checkout at runtime.
	gitCommand = "git"
	// untaggedVersion is reported when HEAD carries no release tag.
	untaggedVersion = "1-dev"
	// dirtySuffix marks a source tree with uncommitted changes.
	dirtySuffix = "-dirty"
	// tagPrefix is stripped from release tags: v1.2.3 becomes 1.2.3.
	tagPrefix = "v"
)

// buildVersion returns the version shown by -v and in the startup log. The
// build-time value wins; otherwise the checkout is inspected.
func buildVersion() string {
	if version != "" {
		return version
	}

	return formatVersion(gitTag(), gitStatus())
}

// formatVersion maps a release tag and a git porcelain status to the reported
// version. An empty tag means the current commit is untagged; a non-empty
// status means the source tree has uncommitted changes.
func formatVersion(tag, status string) string {
	result := untaggedVersion
	if tag != "" {
		result = strings.TrimPrefix(tag, tagPrefix)
	}

	if status != "" {
		result += dirtySuffix
	}

	return result
}

// gitTag returns the tag that points at HEAD, or "" when the commit is
// untagged or git is unavailable.
func gitTag() string {
	out, err := exec.CommandContext(context.Background(), gitCommand, "describe", "--tags", "--exact-match", "HEAD").Output()
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(out))
}

// gitStatus returns the porcelain working-tree status, or "" when the tree is
// clean or git is unavailable.
func gitStatus() string {
	out, err := exec.CommandContext(context.Background(), gitCommand, "status", "--porcelain").Output()
	if err != nil {
		return ""
	}

	return string(out)
}
