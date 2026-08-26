package main

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	"github.com/networkdefendersecurity/zta/internal/policy"
)

type responseFailureAdapter struct{}

func (responseFailureAdapter) Name() string                              { return "failure" }
func (responseFailureAdapter) Parse(io.Reader) (*adapter.Request, error) { return nil, nil }
func (responseFailureAdapter) Respond(io.Writer, io.Writer, policy.Decision) (int, error) {
	return 0, errors.New("response write failed")
}

func TestRenderResponseFailsClosed(t *testing.T) {
	if code := renderResponse(responseFailureAdapter{}, io.Discard, io.Discard, policy.Decision{Outcome: policy.OutcomeAsk}); code != 2 {
		t.Fatalf("renderResponse code = %d, want 2", code)
	}
}

func TestResolvePolicySelection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo with spaces")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(root))

	t.Run("compiled defaults", func(t *testing.T) {
		path, gotRoot, err := resolvePolicySelection("", "", root)
		if err != nil || path != "" || gotRoot != root {
			t.Fatalf("path=%q root=%q err=%v", path, gotRoot, err)
		}
	})

	t.Run("project policy", func(t *testing.T) {
		path, gotRoot, err := resolvePolicySelection("", token, root)
		if err != nil {
			t.Fatal(err)
		}
		if path != filepath.Join(root, "zta.json") || gotRoot != root {
			t.Fatalf("path=%q root=%q", path, gotRoot)
		}
	})

	t.Run("stale project root", func(t *testing.T) {
		if _, _, err := resolvePolicySelection("", token, t.TempDir()); err == nil {
			t.Fatal("stale project policy root accepted")
		}
	})

	t.Run("project subdirectory", func(t *testing.T) {
		subdir := filepath.Join(root, "subdir")
		if err := os.Mkdir(subdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, _, err := resolvePolicySelection("", token, subdir); err != nil {
			t.Fatalf("project subdirectory rejected: %v", err)
		}
	})

	for _, tc := range []struct{ name, policy, token string }{
		{"conflict", "custom.json", token},
		{"invalid token", "", "%%%"},
		{"relative root", "", base64.RawURLEncoding.EncodeToString([]byte("relative"))},
		{"unclean root", "", base64.RawURLEncoding.EncodeToString([]byte(root + "/.."))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := resolvePolicySelection(tc.policy, tc.token, root); err == nil {
				t.Fatal("invalid policy selection accepted")
			}
		})
	}

	t.Run("selected missing policy is required", func(t *testing.T) {
		path, _, err := resolvePolicySelection(filepath.Join(t.TempDir(), "missing.json"), "", root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Load(path, false); err == nil {
			t.Fatal("missing selected policy fell back to defaults")
		}
	})
}

func TestProjectPolicyIgnoresInheritedPolicy(t *testing.T) {
	t.Setenv("ZTA_POLICY", "/global/policy.json")
	if got := effectivePolicyFile("", "project-token"); got != "" {
		t.Fatalf("project policy inherited ZTA_POLICY %q", got)
	}
	if got := effectivePolicyFile("", ""); got != "/global/policy.json" {
		t.Fatalf("direct invocation ignored ZTA_POLICY: %q", got)
	}
	if got := effectivePolicyFile("explicit.json", "project-token"); got != "explicit.json" {
		t.Fatalf("explicit flag lost: %q", got)
	}
}
