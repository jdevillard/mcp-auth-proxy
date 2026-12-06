package idp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"
	"time"

	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/stretchr/testify/require"
)

type deviceRegistrationResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

func TestDeviceAuthorizationFlow(t *testing.T) {
	for _, backend := range []string{"kvs", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			server, _, _ := setupTestServerBackend(t, backend)
			clientID := registerDeviceClient(t, server.URL, true)
			device := requestDeviceAuthorization(t, server.URL, clientID)

			require.NotEmpty(t, device.DeviceCode)
			require.Len(t, normalizeUserCode(device.UserCode), 8)
			require.Contains(t, device.VerificationURI, DeviceVerificationEndpoint)
			require.Contains(t, device.VerificationURIComplete, "user_code=")
			require.Equal(t, int64(DeviceAuthorizationLifespan/time.Second), device.ExpiresIn)
			require.Equal(t, DevicePollingInterval, device.Interval)

			tokenError := pollDeviceToken(t, server.URL, clientID, device.DeviceCode)
			require.Equal(t, "authorization_pending", tokenError["error"])

			tokenError = pollDeviceToken(t, server.URL, clientID, device.DeviceCode)
			require.Equal(t, "slow_down", tokenError["error"])

			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			browser := &http.Client{
				Jar: jar,
				CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			verificationURL, err := url.Parse(device.VerificationURIComplete)
			require.NoError(t, err)
			response, err := browser.Get(server.URL + verificationURL.RequestURI())
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			response.Body.Close()

			form := url.Values{
				"user_code": {device.UserCode},
				"action":    {"authorize"},
			}
			response, err = browser.PostForm(server.URL+DeviceVerificationEndpoint, form)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode)
			response.Body.Close()

			result := exchangeDeviceCode(t, server.URL, clientID, device.DeviceCode)
			require.NotEmpty(t, result["access_token"])
			require.NotEmpty(t, result["refresh_token"])
			require.Equal(t, "bearer", result["token_type"])
			require.Contains(t, result["scope"], "test")

			refreshResponse, err := http.PostForm(server.URL+TokenEndpoint, url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {clientID},
				"refresh_token": {result["refresh_token"].(string)},
			})
			require.NoError(t, err)
			var refreshResult map[string]any
			require.NoError(t, json.NewDecoder(refreshResponse.Body).Decode(&refreshResult))
			refreshResponse.Body.Close()
			require.Equal(t, http.StatusOK, refreshResponse.StatusCode)
			require.NotEmpty(t, refreshResult["access_token"])

			tokenError = pollDeviceToken(t, server.URL, clientID, device.DeviceCode)
			require.Equal(t, "invalid_grant", tokenError["error"])
		})
	}
}

func TestDeviceAuthorizationCanBeDenied(t *testing.T) {
	server, _, _ := setupTestServer(t)
	clientID := registerDeviceClient(t, server.URL, false)
	device := requestDeviceAuthorization(t, server.URL, clientID)

	response, err := http.PostForm(server.URL+DeviceVerificationEndpoint, url.Values{
		"user_code": {device.UserCode},
		"action":    {"deny"},
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)
	response.Body.Close()

	tokenError := pollDeviceToken(t, server.URL, clientID, device.DeviceCode)
	require.Equal(t, "access_denied", tokenError["error"])
}

func TestDeviceAuthorizationIsSingleUseConcurrently(t *testing.T) {
	for _, backend := range []string{"kvs", "sqlite"} {
		t.Run(backend, func(t *testing.T) {
			server, _, _ := setupTestServerBackend(t, backend)
			clientID := registerDeviceClient(t, server.URL, false)
			device := requestDeviceAuthorization(t, server.URL, clientID)

			response, err := http.PostForm(server.URL+DeviceVerificationEndpoint, url.Values{
				"user_code": {device.UserCode},
				"action":    {"authorize"},
			})
			require.NoError(t, err)
			response.Body.Close()

			statuses := make(chan int, 2)
			for i := 0; i < 2; i++ {
				go func() {
					response, err := http.PostForm(server.URL+TokenEndpoint, url.Values{
						"grant_type":  {DeviceCodeGrantType},
						"client_id":   {clientID},
						"device_code": {device.DeviceCode},
					})
					if err != nil {
						statuses <- 0
						return
					}
					response.Body.Close()
					statuses <- response.StatusCode
				}()
			}
			results := []int{<-statuses, <-statuses}
			require.Contains(t, results, http.StatusOK)
			require.Contains(t, results, http.StatusBadRequest)
		})
	}
}

func TestDeviceAuthorizationExpired(t *testing.T) {
	oldLifespan := DeviceAuthorizationLifespan
	DeviceAuthorizationLifespan = time.Nanosecond
	t.Cleanup(func() { DeviceAuthorizationLifespan = oldLifespan })

	server, _, _ := setupTestServer(t)
	clientID := registerDeviceClient(t, server.URL, false)
	device := requestDeviceAuthorization(t, server.URL, clientID)
	require.Zero(t, device.ExpiresIn)

	tokenError := pollDeviceToken(t, server.URL, clientID, device.DeviceCode)
	require.Equal(t, "expired_token", tokenError["error"])
}

func TestDeviceAuthorizationClientBinding(t *testing.T) {
	server, _, _ := setupTestServer(t)
	firstClient := registerDeviceClient(t, server.URL, false)
	secondClient := registerDeviceClient(t, server.URL, false)
	device := requestDeviceAuthorization(t, server.URL, firstClient)

	tokenError := pollDeviceToken(t, server.URL, secondClient, device.DeviceCode)
	require.Equal(t, "invalid_grant", tokenError["error"])
}

func TestDeviceVerificationRequiresLogin(t *testing.T) {
	server := setupTestServerNoAuth(t)
	clientID := registerDeviceClient(t, server.URL, false)
	device := requestDeviceAuthorization(t, server.URL, clientID)
	verificationURL, err := url.Parse(device.VerificationURIComplete)
	require.NoError(t, err)

	client := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Get(server.URL + verificationURL.RequestURI())
	require.NoError(t, err)
	response.Body.Close()
	require.Equal(t, http.StatusFound, response.StatusCode)
	require.Contains(t, response.Header.Get("Location"), auth.LoginEndpoint)
}

func TestDeviceAuthorizationRejectsUnsupportedClientAndScope(t *testing.T) {
	server, _, _ := setupTestServer(t)

	registration, err := json.Marshal(registrationRequest{
		ClientName:              "Authorization Code Client",
		GrantTypes:              []string{"authorization_code"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
		Scope:                   "test",
		RedirectURIs:            []string{"http://127.0.0.1/callback"},
	})
	require.NoError(t, err)
	response, err := http.Post(server.URL+RegistrationEndpoint, "application/json", bytes.NewReader(registration))
	require.NoError(t, err)
	var client registrationResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&client))
	response.Body.Close()

	for _, test := range []struct {
		name     string
		clientID string
		scope    string
		code     string
	}{
		{name: "unsupported grant", clientID: client.ClientID, scope: "test", code: "unauthorized_client"},
		{name: "unregistered scope", clientID: registerDeviceClient(t, server.URL, false), scope: "admin", code: "invalid_scope"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response, err := http.PostForm(server.URL+DeviceAuthorizationEndpoint, url.Values{
				"client_id": {test.clientID},
				"scope":     {test.scope},
			})
			require.NoError(t, err)
			defer response.Body.Close()
			require.Equal(t, http.StatusBadRequest, response.StatusCode)
			var result map[string]any
			require.NoError(t, json.NewDecoder(response.Body).Decode(&result))
			require.Equal(t, test.code, result["error"])
		})
	}
}

func TestDeviceAuthorizationSupportsPublicRefreshClientWithoutExplicitDeviceGrant(t *testing.T) {
	server, _, _ := setupTestServer(t)

	request, err := json.Marshal(registrationRequest{
		ClientName:              "GitHub Copilot CLI",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		TokenEndpointAuthMethod: "none",
		RedirectURIs:            []string{"http://127.0.0.1:59036/"},
	})
	require.NoError(t, err)
	response, err := http.Post(server.URL+RegistrationEndpoint, "application/json", bytes.NewReader(request))
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusCreated, response.StatusCode)

	var client registrationResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&client))
	require.Contains(t, client.GrantTypes, DeviceCodeGrantType)

	deviceResponse, err := http.PostForm(server.URL+DeviceAuthorizationEndpoint, url.Values{
		"client_id": {client.ClientID},
		"resource":  {"http://localhost:8083/api/mcp"},
	})
	require.NoError(t, err)
	defer deviceResponse.Body.Close()
	require.Equal(t, http.StatusOK, deviceResponse.StatusCode)
}

func registerDeviceClient(t *testing.T, serverURL string, refresh bool) string {
	t.Helper()
	grantTypes := []string{DeviceCodeGrantType}
	if refresh {
		grantTypes = append(grantTypes, "refresh_token")
	}
	request, err := json.Marshal(registrationRequest{
		ClientName:              "Device CLI",
		GrantTypes:              grantTypes,
		ResponseTypes:           []string{},
		TokenEndpointAuthMethod: "none",
		Scope:                   "test",
		RedirectURIs:            []string{},
	})
	require.NoError(t, err)
	response, err := http.Post(serverURL+RegistrationEndpoint, "application/json", bytes.NewReader(request))
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusCreated, response.StatusCode)
	var registration registrationResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&registration))
	return registration.ClientID
}

func requestDeviceAuthorization(t *testing.T, serverURL, clientID string) deviceRegistrationResponse {
	t.Helper()
	response, err := http.PostForm(serverURL+DeviceAuthorizationEndpoint, url.Values{
		"client_id": {clientID},
		"scope":     {"test"},
	})
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, "no-store", response.Header.Get("Cache-Control"))
	var device deviceRegistrationResponse
	require.NoError(t, json.NewDecoder(response.Body).Decode(&device))
	return device
}

func pollDeviceToken(t *testing.T, serverURL, clientID, deviceCode string) map[string]any {
	t.Helper()
	response, err := http.PostForm(serverURL+TokenEndpoint, url.Values{
		"grant_type":  {DeviceCodeGrantType},
		"client_id":   {clientID},
		"device_code": {deviceCode},
	})
	require.NoError(t, err)
	defer response.Body.Close()
	var result map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&result))
	require.NotEqual(t, http.StatusOK, response.StatusCode, "expected token polling error, got %s", response.Status)
	return result
}

func exchangeDeviceCode(t *testing.T, serverURL, clientID, deviceCode string) map[string]any {
	t.Helper()
	response, err := http.PostForm(serverURL+TokenEndpoint, url.Values{
		"grant_type":  {DeviceCodeGrantType},
		"client_id":   {clientID},
		"device_code": {deviceCode},
	})
	require.NoError(t, err)
	defer response.Body.Close()
	var result map[string]any
	require.NoError(t, json.NewDecoder(response.Body).Decode(&result))
	require.Equal(t, http.StatusOK, response.StatusCode, fmt.Sprintf("%v", result))
	return result
}
