// Package verify performs optional (--verify, OFF by default) read-only
// credential verification using a single identity call per provider. It never
// enumerates resources or modifies state. Any network or unexpected error
// maps to StateUnknown.
package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/flysand-ZR-7/stealthsecret/internal/score"
)

// State represents the verification outcome of a candidate credential.
type State string

const (
	StateVerified State = "verified"
	StateInvalid  State = "invalid"
	StateUnknown  State = "unknown"
)

// Result holds the verification status and a non-sensitive summary message.
type Result struct {
	State State
	Info  string
}

// Endpoints allows overriding provider base URLs for unit testing.
type Endpoints struct {
	GitHub      string
	GitLab      string
	Slack       string
	Stripe      string
	SendGrid    string
	OpenAI      string
	Anthropic   string
	HuggingFace string
	NPM         string
}

func defaultEndpoints() Endpoints {
	return Endpoints{
		GitHub:      "https://api.github.com",
		GitLab:      "https://gitlab.com",
		Slack:       "https://slack.com",
		Stripe:      "https://api.stripe.com",
		SendGrid:    "https://api.sendgrid.com",
		OpenAI:      "https://api.openai.com",
		Anthropic:   "https://api.anthropic.com",
		HuggingFace: "https://huggingface.co",
		NPM:         "https://registry.npmjs.org",
	}
}

// Verifier performs single read-only identity checks for supported providers.
type Verifier struct {
	client    *http.Client
	endpoints Endpoints
}

// New creates a Verifier with strict TLS verification enabled and a safe timeout.
func New(client *http.Client, endpoints *Endpoints) *Verifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	ep := defaultEndpoints()
	if endpoints != nil {
		if endpoints.GitHub != "" {
			ep.GitHub = strings.TrimRight(endpoints.GitHub, "/")
		}
		if endpoints.GitLab != "" {
			ep.GitLab = strings.TrimRight(endpoints.GitLab, "/")
		}
		if endpoints.Slack != "" {
			ep.Slack = strings.TrimRight(endpoints.Slack, "/")
		}
		if endpoints.Stripe != "" {
			ep.Stripe = strings.TrimRight(endpoints.Stripe, "/")
		}
		if endpoints.SendGrid != "" {
			ep.SendGrid = strings.TrimRight(endpoints.SendGrid, "/")
		}
		if endpoints.OpenAI != "" {
			ep.OpenAI = strings.TrimRight(endpoints.OpenAI, "/")
		}
		if endpoints.Anthropic != "" {
			ep.Anthropic = strings.TrimRight(endpoints.Anthropic, "/")
		}
		if endpoints.HuggingFace != "" {
			ep.HuggingFace = strings.TrimRight(endpoints.HuggingFace, "/")
		}
		if endpoints.NPM != "" {
			ep.NPM = strings.TrimRight(endpoints.NPM, "/")
		}
	}
	return &Verifier{client: client, endpoints: ep}
}

// VerifyAll verifies actionable findings in place (skipping info-level hits and
// any unsupported providers). Errors always resolve to StateUnknown.
func (v *Verifier) VerifyAll(ctx context.Context, findings []score.Finding, minScore int) {
	for i := range findings {
		if ctx.Err() != nil {
			break
		}
		if findings[i].Severity == score.SeverityInfo || findings[i].Score < minScore {
			continue
		}
		res := v.Verify(ctx, findings[i].Rule, findings[i].RawSecret)
		findings[i].VerifyState = string(res.State)
		findings[i].VerifyInfo = res.Info
	}
}

// Verify executes at most one read-only identity check for a credential based on
// its distinctive prefix. Unsupported providers return StateUnknown without making
// any network call.
func (v *Verifier) Verify(ctx context.Context, ruleName, secret string) Result {
	s := strings.TrimSpace(secret)
	if s == "" {
		return Result{State: StateUnknown, Info: "empty credential"}
	}

	switch {
	case strings.HasPrefix(s, "github_pat_") ||
		strings.HasPrefix(s, "ghp_") || strings.HasPrefix(s, "gho_") ||
		strings.HasPrefix(s, "ghu_") || strings.HasPrefix(s, "ghs_") ||
		strings.HasPrefix(s, "ghr_"):
		return v.checkBearer(ctx, v.endpoints.GitHub+"/user", "Bearer "+s, map[string]string{
			"Accept":               "application/vnd.github+json",
			"X-GitHub-Api-Version": "2022-11-28",
		}, "github")

	case strings.HasPrefix(s, "glpat-"):
		return v.checkHeader(ctx, v.endpoints.GitLab+"/api/v4/user", "PRIVATE-TOKEN", s, nil, "gitlab")

	case strings.HasPrefix(s, "xoxb-") || strings.HasPrefix(s, "xoxp-") ||
		strings.HasPrefix(s, "xoxa-") || strings.HasPrefix(s, "xoxs-"):
		return v.checkSlack(ctx, s)

	case strings.HasPrefix(s, "sk_live_") || strings.HasPrefix(s, "sk_test_") ||
		strings.HasPrefix(s, "rk_live_") || strings.HasPrefix(s, "rk_test_"):
		return v.checkBasicAuth(ctx, v.endpoints.Stripe+"/v1/account", s, "", "stripe")

	case strings.HasPrefix(s, "SG."):
		return v.checkBearer(ctx, v.endpoints.SendGrid+"/v3/user/profile", "Bearer "+s, nil, "sendgrid")

	case strings.HasPrefix(s, "sk-ant-"):
		return v.checkHeader(ctx, v.endpoints.Anthropic+"/v1/models", "x-api-key", s, map[string]string{
			"anthropic-version": "2023-06-01",
		}, "anthropic")

	case strings.HasPrefix(s, "sk-proj-") || strings.HasPrefix(s, "sk-svcacct-") || strings.HasPrefix(s, "sk-admin-"):
		return v.checkBearer(ctx, v.endpoints.OpenAI+"/v1/models", "Bearer "+s, nil, "openai")

	case strings.HasPrefix(s, "hf_"):
		return v.checkBearer(ctx, v.endpoints.HuggingFace+"/api/whoami-v2", "Bearer "+s, nil, "huggingface")

	case strings.HasPrefix(s, "npm_"):
		return v.checkBearer(ctx, v.endpoints.NPM+"/-/whoami", "Bearer "+s, nil, "npm")

	default:
		_ = ruleName
		return Result{State: StateUnknown, Info: "provider verification not implemented"}
	}
}

func (v *Verifier) checkBearer(ctx context.Context, endpoint, authVal string, extra map[string]string, provider string) Result {
	return v.checkHeader(ctx, endpoint, "Authorization", authVal, extra, provider)
}

func (v *Verifier) checkHeader(ctx context.Context, endpoint, hdrName, hdrVal string, extra map[string]string, provider string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{State: StateUnknown, Info: provider + ": request build error"}
	}
	req.Header.Set("User-Agent", "stealthsecret")
	req.Header.Set(hdrName, hdrVal)
	for k, val := range extra {
		req.Header.Set(k, val)
	}
	return v.doSimpleIdentityCall(req, provider)
}

func (v *Verifier) checkBasicAuth(ctx context.Context, endpoint, user, pass, provider string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Result{State: StateUnknown, Info: provider + ": request build error"}
	}
	req.Header.Set("User-Agent", "stealthsecret")
	req.SetBasicAuth(user, pass)
	return v.doSimpleIdentityCall(req, provider)
}

func (v *Verifier) doSimpleIdentityCall(req *http.Request, provider string) Result {
	res, err := v.client.Do(req)
	if err != nil {
		return Result{State: StateUnknown, Info: provider + ": network/transport error"}
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))

	switch res.StatusCode {
	case http.StatusOK:
		return Result{State: StateVerified, Info: provider + ": active identity confirmed"}
	case http.StatusUnauthorized:
		return Result{State: StateInvalid, Info: provider + ": unauthorized (invalid or revoked)"}
	default:
		return Result{State: StateUnknown, Info: provider + ": inconclusive HTTP status"}
	}
}

func (v *Verifier) checkSlack(ctx context.Context, token string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoints.Slack+"/api/auth.test", nil)
	if err != nil {
		return Result{State: StateUnknown, Info: "slack: request build error"}
	}
	req.Header.Set("User-Agent", "stealthsecret")
	req.Header.Set("Authorization", "Bearer "+token)

	res, err := v.client.Do(req)
	if err != nil {
		return Result{State: StateUnknown, Info: "slack: network/transport error"}
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 16384))
	if err != nil || res.StatusCode != http.StatusOK {
		return Result{State: StateUnknown, Info: "slack: inconclusive response"}
	}
	var payload struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Result{State: StateUnknown, Info: "slack: parse error"}
	}
	if payload.OK {
		return Result{State: StateVerified, Info: "slack: active identity confirmed"}
	}
	switch payload.Error {
	case "invalid_auth", "token_revoked", "account_inactive", "not_authed":
		return Result{State: StateInvalid, Info: "slack: " + payload.Error}
	default:
		return Result{State: StateUnknown, Info: "slack: inconclusive"}
	}
}
