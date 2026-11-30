package moderator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifierURLPreFilterEscalates(t *testing.T) {
	c := &LLMClassifier{APIURL: "http://invalid", APIKey: "k", MaxURLs: 2}
	v, err := c.Classify(context.Background(), Input{
		SiteName: "AI",
		PostPath: "/posts/a/",
		Author:   "Spammer",
		Body:     "Check https://a.test and https://b.test and www.c.test now!",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v.Decision != DecisionEscalate {
		t.Fatalf("expected escalate for >2 URLs, got %+v", v)
	}
}

func TestClassifierDecisionsAndFailClosed(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		content  string
		want     string
		wantErr  bool
	}{
		{
			name:    "high confidence approve",
			status:  200,
			content: `{"decision":"approve","confidence":0.95,"reason":"Constructive technical discussion"}`,
			want:    DecisionApprove,
		},
		{
			name:    "low confidence approve fails closed to escalate",
			status:  200,
			content: `{"decision":"approve","confidence":0.60,"reason":"Somewhat ambiguous"}`,
			want:    DecisionEscalate,
		},
		{
			name:    "high confidence reject",
			status:  200,
			content: `{"decision":"reject","confidence":0.98,"reason":"Abusive harassment"}`,
			want:    DecisionReject,
		},
		{
			name:    "malformed json fails closed to escalate",
			status:  200,
			content: `not json at all`,
			want:    DecisionEscalate,
			wantErr: true,
		},
		{
			name:    "upstream 500 fails closed to escalate",
			status:  500,
			content: `internal error`,
			want:    DecisionEscalate,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-key" {
					t.Errorf("missing auth header")
				}
				var req map[string]any
				_ = json.NewDecoder(r.Body).Decode(&req)
				// Ensure zero tools are sent.
				if _, hasTools := req["tools"]; hasTools {
					t.Errorf("moderator request must never expose tools")
				}
				msgs := req["messages"].([]any)
				sysMsg := msgs[0].(map[string]any)["content"].(string)
				if !strings.Contains(sysMsg, "untrusted_comment_") {
					t.Errorf("expected randomized untrusted delimiter in system prompt")
				}
				w.WriteHeader(tc.status)
				if tc.status == 200 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"choices": []map[string]any{
							{"message": map[string]string{"content": tc.content}},
						},
					})
				}
			}))
			defer srv.Close()

			c := &LLMClassifier{
				APIURL:        srv.URL,
				APIKey:        "test-key",
				Model:         "deepseek-chat",
				MinConfidence: 0.85,
				HTTPClient:    srv.Client(),
			}
			v, err := c.Classify(context.Background(), Input{
				SiteName: "AI — Ondra Linek",
				SiteNote: "Bilingual AI blog",
				PostPath: "/posts/end-of-encryption/",
				Lang:     "en",
				Author:   "Reader",
				Body:     "Great breakdown of RSA vs EC.",
			})
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if v.Decision != tc.want {
				t.Fatalf("got decision %q, want %q (%+v)", v.Decision, tc.want, v)
			}
		})
	}
}
