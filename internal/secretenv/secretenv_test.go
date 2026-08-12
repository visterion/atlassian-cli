package secretenv

import (
	"os"
	"strings"
	"testing"
)

func TestFilterRemovesEveryCredentialCarryingVariable(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"HOME=/home/u",
		"ATL_TOKEN=secret-token",
		"ATL_JIRA_TOKEN=jira-secret",
		"ATL_CONFLUENCE_TOKEN=confluence-secret",
		"ATL_BITBUCKET_TOKEN=bitbucket-secret",
		"ATL_FUTUREPRODUCT_TOKEN=future-secret",
		"ATL_STORE_PASSPHRASE=passphrase",
		// Not secrets: a child that needs to know which context or store
		// atl is using must still be able to.
		"ATL_CONTEXT=acme",
		"ATL_STORE=file",
	}
	got := strings.Join(filter(in), "\n")
	for _, gone := range []string{"secret-token", "jira-secret", "confluence-secret", "bitbucket-secret", "future-secret", "passphrase"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q was passed to the child:\n%s", gone, got)
		}
	}
	for _, kept := range []string{"PATH=/usr/bin", "HOME=/home/u", "ATL_CONTEXT=acme", "ATL_STORE=file"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q was stripped, and it is not a credential:\n%s", kept, got)
		}
	}
}

func TestSanitizedReadsTheRealEnvironment(t *testing.T) {
	t.Setenv("ATL_TOKEN", "a-real-looking-token")
	t.Setenv("ATL_SECRETENV_MARKER", "kept")
	got := strings.Join(Sanitized(), "\n")
	if strings.Contains(got, "a-real-looking-token") {
		t.Fatal("Sanitized must strip ATL_TOKEN from the process environment")
	}
	if !strings.Contains(got, "ATL_SECRETENV_MARKER=kept") {
		t.Fatal("Sanitized must otherwise pass the environment through")
	}
	if len(Sanitized()) != len(os.Environ())-1 {
		t.Fatalf("Sanitized removed %d variables, want exactly the one secret", len(os.Environ())-len(Sanitized()))
	}
}
