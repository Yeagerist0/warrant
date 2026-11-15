package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yeagerist0/warrant/internal/llmrank"
)

func TestRankerFromEnv(t *testing.T) {
	t.Setenv("WARRANT_LLM_RANK", "")
	t.Setenv("WARRANT_LLM_API_KEY", "")

	r, mode, err := rankerFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := r.(llmrank.Identity); !ok {
		t.Fatalf("expected Identity ranker when WARRANT_LLM_RANK is unset, got %T", r)
	}
	if !strings.Contains(mode, "hand-written") {
		t.Errorf("mode = %q, expected hand-written note", mode)
	}

	t.Setenv("WARRANT_LLM_RANK", "1")
	if _, _, err := rankerFromEnv(); err == nil {
		t.Fatal("expected error when WARRANT_LLM_RANK=1 without WARRANT_LLM_API_KEY")
	}

	t.Setenv("WARRANT_LLM_API_KEY", "test-key")
	t.Setenv("WARRANT_LLM_MODEL", "custom-model")
	r, mode, err = rankerFromEnv()
	if err != nil {
		t.Fatalf("unexpected error with key set: %v", err)
	}
	if _, ok := r.(*llmrank.LLMRanker); !ok {
		t.Fatalf("expected *llmrank.LLMRanker, got %T", r)
	}
	if !strings.Contains(mode, "custom-model") {
		t.Errorf("mode = %q, expected custom-model", mode)
	}
}

func TestCmdValidationErrors(t *testing.T) {
	if err := cmdScope([]string{"only-one"}); err == nil {
		t.Error("cmdScope with bad arg count should error")
	}
	if err := cmdFetch([]string{"only-one"}); err == nil {
		t.Error("cmdFetch with bad arg count should error")
	}
	if err := cmdRecon([]string{"only-one"}); err == nil {
		t.Error("cmdRecon with bad arg count should error")
	}

	dir := t.TempDir()
	scopeFile := filepath.Join(dir, "scope.json")
	if err := os.WriteFile(scopeFile, []byte(`{"engagement":"test","authority":"local","allow":[{"host":"example.com"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdRecon([]string{scopeFile, "https://other.example.net/"}); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Errorf("cmdRecon out-of-scope seed error = %v, want out of scope", err)
	}
}
