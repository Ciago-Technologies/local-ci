package review

import (
	"strings"
	"testing"
)

func TestSensitiveSecretNameSegments(t *testing.T) {
	yes := []string{"apiKey", "stripeKey", "API_KEY", "clientSecret", "dbPassword", "authToken", "access_token", "privateKey", "myCredential", "key", "token", "awsSecretAccessKey"}
	no := []string{"monkey", "keyboard", "tokenizer", "secretary", "author", "name", "count", "monkeyBusiness", "keystone"}
	for _, n := range yes {
		if !sensitiveSecretName(n) {
			t.Errorf("sensitiveSecretName(%q) = false, want true", n)
		}
	}
	for _, n := range no {
		if sensitiveSecretName(n) {
			t.Errorf("sensitiveSecretName(%q) = true, want false", n)
		}
	}
}

func TestSecretOnLineStripeKey(t *testing.T) {
	if !secretOnLine(`var stripeKey = "sk_live_REPROSECRET1234567890"`) {
		t.Fatal("stripeKey assignment must be detected")
	}
	if secretOnLine(`var monkey = "banana-banana-banana"`) {
		t.Fatal("monkey assignment must not be detected")
	}
}

// Regression (Osier Stage 2 diff, 4 Dec 2026): member-access values
// in code fired 22 critical false positives. A dotted identifier
// path is a reference, not a literal.
func TestSecretBareMemberAccessNotSecret(t *testing.T) {
	code := []string{
		`        idempotency_key: row.idempotency_key,`,
		`        signing_key_id: row.signing_key_id,`,
		`        "next_page_token": page.next_page_token,`,
		`        "signing_key_id": c.signing_key_id,`,
		`	Token: cfg.Token,`,
		`	public_key: keypair.public_key,`,
		`	token = cfg.LoadToken()`,
		`	password = loadSecret()`,
	}
	for _, line := range code {
		if secretOnLine(line) {
			t.Errorf("member-access line flagged as secret: %q", line)
		}
	}
	// Bare literals still fire in code and config contexts.
	if !secretOnLine(`API_KEY=abcd1234efgh5678ijkl`) {
		t.Error("bare env-style secret in code context must be detected")
	}
	if !secretOnLineFor(`api_key: abc123.def456ghi789`, true) {
		t.Error("dotted bare value in a config file must still be detected")
	}
	if !secretOnLine(`password: "correcthorsebatterystaple"`) {
		t.Error("quoted secret must still be detected")
	}
}

func TestRedactSecretsStripeKey(t *testing.T) {
	out := RedactSecrets(`var stripeKey = "sk_live_REPROSECRET1234567890"`)
	if strings.Contains(out, "REPROSECRET") {
		t.Fatalf("secret survived redaction: %s", out)
	}
	if !strings.Contains(out, "stripeKey") {
		t.Fatalf("redaction lost context: %s", out)
	}
	plain := RedactSecrets(`var monkey = "banana-banana-banana"`)
	if plain != `var monkey = "banana-banana-banana"` {
		t.Fatalf("non-secret line was modified: %s", plain)
	}
}
