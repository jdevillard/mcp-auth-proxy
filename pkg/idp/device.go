package idp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"go.uber.org/zap"
)

const (
	DeviceAuthorizationEndpoint = "/.idp/device/auth"
	DeviceVerificationEndpoint  = "/.idp/device"
	DeviceCodeGrantType         = "urn:ietf:params:oauth:grant-type:device_code"

	defaultDeviceAuthorizationLifespan = 10 * time.Minute
	defaultDevicePollingInterval       = 5
	maxUserCodeAttempts                = 5
	maxVerificationAttempts            = 10
	verificationAttemptWindow          = 5 * time.Minute
)

var (
	DeviceAuthorizationLifespan = defaultDeviceAuthorizationLifespan
	DevicePollingInterval       = int64(defaultDevicePollingInterval)
)

type deviceVerificationLimiter struct {
	mu       sync.Mutex
	attempts map[string]*verificationAttempt
}

type verificationAttempt struct {
	start time.Time
	count int
}

func newDeviceVerificationLimiter() *deviceVerificationLimiter {
	return &deviceVerificationLimiter{attempts: make(map[string]*verificationAttempt)}
}

func (l *deviceVerificationLimiter) Allow(identity string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, attempt := range l.attempts {
		if now.Sub(attempt.start) >= verificationAttemptWindow {
			delete(l.attempts, key)
		}
	}
	attempt := l.attempts[identity]
	if attempt == nil || now.Sub(attempt.start) >= verificationAttemptWindow {
		l.attempts[identity] = &verificationAttempt{start: now, count: 1}
		return true
	}
	if attempt.count >= maxVerificationAttempts {
		return false
	}
	attempt.count++
	return true
}

func (l *deviceVerificationLimiter) Reset(identity string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, identity)
}

type deviceAuthorizationRequest struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int64  `json:"expires_in"`
	Interval                int64  `json:"interval"`
}

type deviceGrantHandler struct {
	accessTokenStrategy  oauth2.AccessTokenStrategy
	refreshTokenStrategy oauth2.RefreshTokenStrategy
	storage              interface {
		oauth2.CoreStorage
		repository.DeviceAuthorizationStorage
	}
	config *fosite.Config
}

func deviceGrantFactory(config fosite.Configurator, storage any, strategy any) any {
	return &deviceGrantHandler{
		accessTokenStrategy:  strategy.(oauth2.AccessTokenStrategy),
		refreshTokenStrategy: strategy.(oauth2.RefreshTokenStrategy),
		storage: storage.(interface {
			oauth2.CoreStorage
			repository.DeviceAuthorizationStorage
		}),
		config: config.(*fosite.Config),
	}
}

func (h *deviceGrantHandler) CanHandleTokenEndpointRequest(_ context.Context, request fosite.AccessRequester) bool {
	return request.GetGrantTypes().ExactOne(DeviceCodeGrantType)
}

func (h *deviceGrantHandler) CanSkipClientAuth(context.Context, fosite.AccessRequester) bool {
	return false
}

func (h *deviceGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return fosite.ErrUnknownRequest
	}
	if !request.GetClient().GetGrantTypes().Has(DeviceCodeGrantType) {
		return fosite.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 client is not allowed to use grant %q.", DeviceCodeGrantType)
	}
	deviceCode := request.GetRequestForm().Get("device_code")
	if deviceCode == "" {
		return fosite.ErrInvalidRequest.WithHint("The device_code request parameter is required.")
	}

	authorization, slowDown, err := h.storage.PollDeviceAuthorization(ctx, hashDeviceCode(deviceCode), time.Now().UTC())
	if err != nil {
		return deviceCodeLookupError(err)
	}
	if authorization.ClientID != request.GetClient().GetID() {
		return fosite.ErrInvalidGrant.WithHint("The device code was issued to another OAuth 2.0 client.")
	}
	if !authorization.ExpiresAt.After(time.Now().UTC()) {
		return newDeviceError("expired_token", "The device code has expired.", http.StatusBadRequest)
	}
	if slowDown {
		return newDeviceError("slow_down", "The client is polling too frequently.", http.StatusBadRequest)
	}

	switch authorization.Status {
	case repository.DeviceAuthorizationPending:
		return newDeviceError("authorization_pending", "The resource owner has not completed authorization.", http.StatusBadRequest)
	case repository.DeviceAuthorizationDenied:
		return newDeviceError("access_denied", "The resource owner denied the device authorization request.", http.StatusBadRequest)
	case repository.DeviceAuthorizationAuthorized:
		if err := json.Unmarshal(authorization.SessionData, request.GetSession()); err != nil {
			return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
		}
		request.SetID(authorization.RequestID)
		request.SetRequestedScopes(authorization.Scopes)
		request.SetRequestedAudience(authorization.Audience)
		accessExpiresAt := time.Now().UTC().Add(h.config.GetAccessTokenLifespan(ctx)).Round(time.Second)
		request.GetSession().SetExpiresAt(fosite.AccessToken, accessExpiresAt)
		refreshExpiresAt := time.Now().UTC().Add(h.config.GetRefreshTokenLifespan(ctx)).Round(time.Second)
		request.GetSession().SetExpiresAt(fosite.RefreshToken, refreshExpiresAt)
		return nil
	default:
		return fosite.ErrInvalidGrant.WithHint("The device code has already been used.")
	}
}

func (h *deviceGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return fosite.ErrUnknownRequest
	}
	codeHash := hashDeviceCode(request.GetRequestForm().Get("device_code"))
	authorization, err := h.storage.GetDeviceAuthorizationByCode(ctx, codeHash)
	if err != nil {
		return deviceCodeLookupError(err)
	}
	for _, scope := range authorization.Scopes {
		request.GrantScope(scope)
	}
	for _, audience := range authorization.Audience {
		request.GrantAudience(audience)
	}

	accessToken, accessSignature, err := h.accessTokenStrategy.GenerateAccessToken(ctx, request)
	if err != nil {
		return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
	}
	var refreshToken, refreshSignature string
	if request.GetClient().GetGrantTypes().Has("refresh_token") {
		refreshToken, refreshSignature, err = h.refreshTokenStrategy.GenerateRefreshToken(ctx, request)
		if err != nil {
			return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
		}
	}
	if err := h.storage.CompleteDeviceAuthorization(ctx, codeHash, time.Now().UTC(), accessSignature, refreshSignature, request.Sanitize([]string{})); err != nil {
		return deviceCodeLookupError(err)
	}

	response.SetAccessToken(accessToken)
	response.SetTokenType("bearer")
	response.SetExpiresIn(h.config.GetAccessTokenLifespan(ctx))
	response.SetScopes(request.GetGrantedScopes())
	if refreshToken != "" {
		response.SetExtra("refresh_token", refreshToken)
	}
	return nil
}

func (a *IDPRouter) handleDeviceAuthorization(c *gin.Context) {
	if c.Request.Method != http.MethodPost {
		writeDeviceEndpointError(c, http.StatusMethodNotAllowed, "invalid_request", "The device authorization endpoint requires POST.")
		return
	}
	if err := c.Request.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
		writeDeviceEndpointError(c, http.StatusBadRequest, "invalid_request", "Unable to parse the request form.")
		return
	}
	client, err := a.clientAuthenticator(c.Request.Context(), c.Request, c.Request.PostForm)
	if err != nil {
		status := http.StatusUnauthorized
		var oauthErr *fosite.RFC6749Error
		if errors.As(err, &oauthErr) {
			status = oauthErr.StatusCode()
		}
		writeDeviceEndpointError(c, status, "invalid_client", "Client authentication failed.")
		return
	}
	if !client.GetGrantTypes().Has(DeviceCodeGrantType) {
		writeDeviceEndpointError(c, http.StatusBadRequest, "unauthorized_client", "The client is not allowed to use the device authorization grant.")
		return
	}

	scopes := strings.Fields(c.PostForm("scope"))
	for _, scope := range scopes {
		if !client.GetScopes().Has(scope) {
			writeDeviceEndpointError(c, http.StatusBadRequest, "invalid_scope", "The requested scope is not registered for this client.")
			return
		}
	}

	now := time.Now().UTC()
	lifespan := DeviceAuthorizationLifespan
	interval := DevicePollingInterval
	for attempt := 0; attempt < maxUserCodeAttempts; attempt++ {
		deviceCode, codeErr := randomDeviceCode()
		if codeErr != nil {
			a.logger.Error("failed to generate device code", zap.Error(codeErr))
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}
		userCode, codeErr := randomUserCode()
		if codeErr != nil {
			a.logger.Error("failed to generate user code", zap.Error(codeErr))
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}
		requestID, codeErr := randomDeviceCode()
		if codeErr != nil {
			a.logger.Error("failed to generate request ID", zap.Error(codeErr))
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}
		authorization := &repository.DeviceAuthorization{
			CodeHash:     hashDeviceCode(deviceCode),
			UserCode:     userCode,
			RequestID:    requestID,
			ClientID:     client.GetID(),
			Scopes:       scopes,
			Audience:     []string{a.externalURL},
			Status:       repository.DeviceAuthorizationPending,
			CreatedAt:    now,
			ExpiresAt:    now.Add(lifespan),
			PollInterval: interval,
		}
		err := a.repo.CreateDeviceAuthorization(c.Request.Context(), authorization)
		if errors.Is(err, repository.ErrDeviceAuthorizationConflict) {
			continue
		}
		if err != nil {
			a.logger.Error("failed to persist device authorization", zap.Error(err))
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}

		verificationURI, err := url.JoinPath(a.externalURL, DeviceVerificationEndpoint)
		if err != nil {
			a.logger.Error("failed to build device verification URL", zap.Error(err))
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}
		completeURI, err := url.Parse(verificationURI)
		if err != nil {
			writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to create a device authorization request.")
			return
		}
		query := completeURI.Query()
		query.Set("user_code", displayUserCode(userCode))
		completeURI.RawQuery = query.Encode()
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.JSON(http.StatusOK, &deviceAuthorizationRequest{
			DeviceCode:              deviceCode,
			UserCode:                displayUserCode(userCode),
			VerificationURI:         verificationURI,
			VerificationURIComplete: completeURI.String(),
			ExpiresIn:               int64(lifespan / time.Second),
			Interval:                interval,
		})
		return
	}
	writeDeviceEndpointError(c, http.StatusInternalServerError, "server_error", "Unable to allocate a unique user code.")
}

func (a *IDPRouter) handleDeviceVerification(c *gin.Context) {
	if c.Request.Method == http.MethodPost {
		a.handleDeviceVerificationPost(c)
		return
	}
	userCode := normalizeUserCode(c.Query("user_code"))
	if userCode == "" {
		a.renderDeviceVerification(c, "", nil, "")
		return
	}
	identity := deviceVerificationIdentity(c)
	if !a.deviceVerificationLimiter.Allow(identity, time.Now().UTC()) {
		c.Data(http.StatusTooManyRequests, "text/html; charset=utf-8", []byte("<!doctype html><html><body><h1>Too many attempts</h1><p>Try again in a few minutes.</p></body></html>"))
		return
	}
	authorization, err := a.repo.GetDeviceAuthorizationByUserCode(c.Request.Context(), userCode)
	if err != nil || !authorization.ExpiresAt.After(time.Now().UTC()) || authorization.Status != repository.DeviceAuthorizationPending {
		a.renderDeviceVerification(c, userCode, nil, "The code is invalid, expired, or has already been used.")
		return
	}
	a.deviceVerificationLimiter.Reset(identity)
	a.renderDeviceVerification(c, userCode, authorization, "")
}

func (a *IDPRouter) handleDeviceVerificationPost(c *gin.Context) {
	userCode := normalizeUserCode(c.PostForm("user_code"))
	action := c.PostForm("action")
	identity := deviceVerificationIdentity(c)
	if !a.deviceVerificationLimiter.Allow(identity, time.Now().UTC()) {
		c.Data(http.StatusTooManyRequests, "text/html; charset=utf-8", []byte("<!doctype html><html><body><h1>Too many attempts</h1><p>Try again in a few minutes.</p></body></html>"))
		return
	}
	authorization, err := a.repo.GetDeviceAuthorizationByUserCode(c.Request.Context(), userCode)
	if err != nil || !authorization.ExpiresAt.After(time.Now().UTC()) || authorization.Status != repository.DeviceAuthorizationPending {
		a.renderDeviceVerification(c, userCode, nil, "The code is invalid, expired, or has already been used.")
		return
	}
	a.deviceVerificationLimiter.Reset(identity)

	if action == "deny" {
		if err := a.repo.DenyDeviceAuthorization(c.Request.Context(), userCode); err != nil {
			a.renderDeviceVerification(c, userCode, authorization, "The authorization request could not be denied. Please try again.")
			return
		}
		a.renderDeviceResult(c, "Device authorization denied", "The requesting CLI will be notified that access was denied.")
		return
	}
	if action != "authorize" {
		a.renderDeviceVerification(c, userCode, authorization, "Choose whether to authorize or deny the request.")
		return
	}

	session := sessions.Default(c)
	subject := "user"
	if userID, ok := session.Get(auth.SessionKeyUserID).(string); ok && userID != "" {
		subject = userID
	}
	var userInfo map[string]any
	if value, ok := session.Get(auth.SessionKeyUserInfo).(string); ok && value != "" {
		_ = json.Unmarshal([]byte(value), &userInfo)
	}
	jwtSession, err := NewJWTSessionWithKey(a.externalURL, subject, a.privKey, userInfo)
	if err != nil {
		a.logger.Error("failed to create device authorization session", zap.Error(err))
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	sessionData, err := json.Marshal(jwtSession)
	if err != nil {
		a.logger.Error("failed to encode device authorization session", zap.Error(err))
		c.AbortWithStatus(http.StatusInternalServerError)
		return
	}
	if err := a.repo.AuthorizeDeviceAuthorization(c.Request.Context(), userCode, sessionData); err != nil {
		a.renderDeviceVerification(c, userCode, authorization, "The code is no longer available. Please start again from the CLI.")
		return
	}
	a.renderDeviceResult(c, "Device authorized", "You can return to the CLI. It will finish signing in automatically.")
}

func (a *IDPRouter) renderDeviceVerification(c *gin.Context, userCode string, authorization *repository.DeviceAuthorization, message string) {
	var body strings.Builder
	body.WriteString("<!doctype html><html><body><h1>Device sign-in</h1>")
	if message != "" {
		fmt.Fprintf(&body, "<p role=\"alert\">%s</p>", html.EscapeString(message))
	}
	if authorization == nil {
		body.WriteString(`<form method="get"><label>Code <input name="user_code" autocomplete="one-time-code" required value="`)
		body.WriteString(html.EscapeString(displayUserCode(userCode)))
		body.WriteString(`"></label> <button type="submit">Continue</button></form>`)
	} else {
		body.WriteString("<p>An application is requesting authorization.</p>")
		fmt.Fprintf(&body, "<p>Client ID: %s</p>", html.EscapeString(authorization.ClientID))
		if len(authorization.Scopes) > 0 {
			fmt.Fprintf(&body, "<p>Requested scopes: %s</p>", html.EscapeString(strings.Join(authorization.Scopes, " ")))
		}
		body.WriteString(`<form method="post"><input type="hidden" name="user_code" value="`)
		body.WriteString(html.EscapeString(displayUserCode(userCode)))
		body.WriteString(`"><button type="submit" name="action" value="authorize">Authorize</button> <button type="submit" name="action" value="deny">Deny</button></form>`)
	}
	body.WriteString("</body></html>")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(body.String()))
}

func (a *IDPRouter) renderDeviceResult(c *gin.Context, title, message string) {
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(fmt.Sprintf(
		"<!doctype html><html><body><h1>%s</h1><p>%s</p></body></html>",
		html.EscapeString(title),
		html.EscapeString(message),
	)))
}

func randomDeviceCode() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomUserCode() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(buf), nil
}

func hashDeviceCode(deviceCode string) string {
	sum := sha256.Sum256([]byte(deviceCode))
	return hex.EncodeToString(sum[:])
}

func normalizeUserCode(userCode string) string {
	userCode = strings.ToUpper(userCode)
	return strings.NewReplacer("-", "", " ", "").Replace(userCode)
}

func displayUserCode(userCode string) string {
	normalized := normalizeUserCode(userCode)
	if len(normalized) != 8 {
		return normalized
	}
	return normalized[:4] + "-" + normalized[4:]
}

func newDeviceError(code, description string, status int) *fosite.RFC6749Error {
	return &fosite.RFC6749Error{
		ErrorField:       code,
		DescriptionField: description,
		CodeField:        status,
	}
}

func deviceCodeLookupError(err error) error {
	if errors.Is(err, repository.ErrDeviceAuthorizationExpired) {
		return newDeviceError("expired_token", "The device code has expired.", http.StatusBadRequest)
	}
	if errors.Is(err, fosite.ErrNotFound) || errors.Is(err, fosite.ErrInvalidGrant) {
		return fosite.ErrInvalidGrant.WithHint("The device code is invalid or expired.")
	}
	return fosite.ErrServerError.WithWrap(err).WithDebug(err.Error())
}

func writeDeviceEndpointError(c *gin.Context, status int, code, description string) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.JSON(status, gin.H{"error": code, "error_description": description})
}

func deviceVerificationIdentity(c *gin.Context) string {
	session := sessions.Default(c)
	if userID, ok := session.Get(auth.SessionKeyUserID).(string); ok && userID != "" {
		return userID
	}
	return c.ClientIP()
}
