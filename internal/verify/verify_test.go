package verify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func synth(parts ...string) string {
	return strings.Join(parts, "")
}

func TestVerifyStatesVerifiedInvalidAndUnknownOnError(t *testing.T) {
	goodGH := synth("gh", "p_", "ValidToken0123456789AbCdEfGhIjKlMnOp")
	badGH := synth("gh", "p_", "RevokedTok0123456789AbCdEfGhIjKlMnOp")
	errGH := synth("gh", "p_", "ServerErr00123456789AbCdEfGhIjKlMnOp")
	goodSlack := synth("xox", "b-", "1234567890-1234567890-abcdefghijkl")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user":
			switch r.Header.Get("Authorization") {
			case "Bearer " + goodGH:
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `{"login":"owner"}`)
			case "Bearer " + badGH:
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
		case "/api/auth.test":
			if r.Header.Get("Authorization") == "Bearer "+goodSlack {
				fmt.Fprint(w, `{"ok":true}`)
			} else {
				fmt.Fprint(w, `{"ok":false,"error":"invalid_auth"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v := New(srv.Client(), &Endpoints{GitHub: srv.URL, Slack: srv.URL})

	if got := v.Verify(context.Background(), "github_token", goodGH); got.State != StateVerified {
		t.Errorf("goodGH state = %q, want verified", got.State)
	}
	if got := v.Verify(context.Background(), "github_token", badGH); got.State != StateInvalid {
		t.Errorf("badGH state = %q, want invalid", got.State)
	}
	if got := v.Verify(context.Background(), "github_token", errGH); got.State != StateUnknown {
		t.Errorf("500 error state = %q, want unknown", got.State)
	}
	if got := v.Verify(context.Background(), "Slack", goodSlack); got.State != StateVerified {
		t.Errorf("goodSlack state = %q, want verified", got.State)
	}
	if got := v.Verify(context.Background(), "unknown_rule", "some_unsupported_token_12345"); got.State != StateUnknown {
		t.Errorf("unsupported provider state = %q, want unknown", got.State)
	}
}
