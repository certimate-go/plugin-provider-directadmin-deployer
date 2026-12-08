package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestUploadCertificate(t *testing.T) {
	for _, tc := range []struct {
		response string
		succeed  bool
	}{
		{"error=0&text=Certificate+and+Key+Saved", true},
		{"error=1&text=private-key-marker", false},
		{`{"error":"0","text":"ok"}`, true},
		{`{"error":1,"text":"private-key-marker"}`, false},
		{"<html>Authentication required</html>", false},
	} {
		t.Run(tc.response, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				user, key, ok := r.BasicAuth()
				if !ok || user != "user" || key != "login-key" {
					t.Error("request did not authenticate with the configured login key")
				}
				if r.Method != http.MethodPost || r.URL.Path != "/CMD_API_SSL" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				if err := r.ParseForm(); err != nil {
					t.Error(err)
				}
				if r.Form.Get("domain") != "example.com" || r.Form.Get("type") != "paste" || r.Form.Get("action") != "save" || r.Form.Get("certificate") != "private-key-marker\nfull-chain-marker\n" {
					t.Error("invalid DirectAdmin certificate request")
				}
				io.WriteString(w, tc.response)
			}))
			defer server.Close()
			req := &plugin.Request{
				AccessConfigJSON:   fmt.Sprintf(`{"serverUrl":%q,"username":"user","loginKey":"login-key","allowInsecureConnections":true}`, server.URL),
				ExtendedConfigJSON: `{"domain":"example.com"}`,
				Deploy:             &plugin.DeployPayload{CertificatePEM: "full-chain-marker", PrivateKeyPEM: "private-key-marker"},
			}
			result, err := (&deployer{}).Process(t.Context(), req, nil)
			if tc.succeed && (err != nil || result == nil || result.Deploy == nil) {
				t.Fatalf("deployment failed: %v", err)
			}
			if !tc.succeed && (err == nil || strings.Contains(err.Error(), "private-key-marker")) {
				t.Fatalf("expected sanitized error, got %v", err)
			}
		})
	}
}
