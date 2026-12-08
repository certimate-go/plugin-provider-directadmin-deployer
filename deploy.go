package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	LoginKey                 string `json:"loginKey"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}

func (*deployer) Process(ctx context.Context, input *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if input == nil || input.Deploy == nil || strings.TrimSpace(input.Deploy.CertificatePEM) == "" || strings.TrimSpace(input.Deploy.PrivateKeyPEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}

	var access accessConfig
	if err := json.Unmarshal([]byte(input.AccessConfigJSON), &access); err != nil ||
		strings.TrimSpace(access.Username) == "" || access.LoginKey == "" || strings.Contains(access.Username, ":") {
		return nil, errors.New("valid DirectAdmin credentials are required")
	}
	var config struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal([]byte(input.ExtendedConfigJSON), &config); err != nil || strings.TrimSpace(config.Domain) == "" {
		return nil, errors.New("DirectAdmin main domain is required")
	}

	server, err := url.Parse(strings.TrimSpace(access.ServerURL))
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
		return nil, errors.New("DirectAdmin server URL must be an HTTPS URL")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if access.AllowInsecureConnections {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{
		"domain": {strings.TrimSpace(config.Domain)}, "action": {"save"}, "type": {"paste"},
		"certificate": {strings.TrimSpace(input.Deploy.PrivateKeyPEM) + "\n" + strings.TrimSpace(input.Deploy.CertificatePEM) + "\n"},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, server.JoinPath("CMD_API_SSL").String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, errors.New("could not construct DirectAdmin certificate request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(access.Username, access.LoginKey)
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("DirectAdmin certificate request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("DirectAdmin certificate request failed: HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return nil, errors.New("could not read DirectAdmin certificate response")
	}
	if !savedCertificate(data) {
		return nil, errors.New("DirectAdmin did not confirm the certificate was saved")
	}
	if logger != nil {
		logger.Info("DirectAdmin certificate deployed")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}

func savedCertificate(data []byte) bool {
	var result struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(data, &result) == nil {
		switch string(result.Error) {
		case "0", `"0"`, "false":
			return true
		default:
			return false
		}
	}
	form, err := url.ParseQuery(strings.TrimSpace(string(data)))
	return err == nil && form.Get("error") == "0"
}
