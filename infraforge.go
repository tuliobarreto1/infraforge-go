// Package infraforge is the official Go SDK for the InfraForge platform.
//
// Example:
//
//	c := infraforge.New(infraforge.Config{
//	    URL:         "https://infraforge.example.com",
//	    ProjectSlug: "my-app",
//	    APIKey:      "if_xxx",
//	})
//	if _, err := c.SignIn(ctx, "alice@example.com", "secret"); err != nil { panic(err) }
//	rows, err := c.Query(ctx, "SELECT id FROM posts WHERE author_id = current_user_id()", nil)
package infraforge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config configures a Client.
type Config struct {
	URL         string        // base URL of the InfraForge instance
	ProjectSlug string        // project slug
	APIKey      string        // project API key
	HTTPClient  *http.Client  // optional, defaults to a 30s-timeout client
	Timeout     time.Duration // ignored if HTTPClient is set; default 30s
}

// User represents a project user.
type User struct {
	ID        string                 `json:"id"`
	Email     string                 `json:"email"`
	Role      string                 `json:"role"`
	Metadata  map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt string                 `json:"created_at,omitempty"`
}

// Session is the result of a successful authentication.
type Session struct {
	User  User   `json:"user"`
	Token string `json:"token"`
}

// SignUpResult is the result of SignUp.
type SignUpResult struct {
	User    *User  // nil if backend didn't return a user object
	Pending bool   // true if HTTP 202 (admin approval required)
	Message string // optional message from backend
}

// AuthError is returned by auth operations.
type AuthError struct {
	Message string
	Pending bool // true when account is pending admin approval
	Status  int
}

func (e *AuthError) Error() string { return e.Message }

// QueryError is returned by Query.
type QueryError struct {
	Message string
	Status  int
}

func (e *QueryError) Error() string { return e.Message }

// Client is the InfraForge SDK client. Safe for concurrent use except for
// session mutation methods (SignIn, SignOut, SetToken).
type Client struct {
	cfg     Config
	http    *http.Client
	session *Session
}

// New creates a new Client.
func New(cfg Config) *Client {
	cfg.URL = strings.TrimRight(cfg.URL, "/")
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		t := cfg.Timeout
		if t == 0 {
			t = 30 * time.Second
		}
		httpClient = &http.Client{Timeout: t}
	}
	return &Client{cfg: cfg, http: httpClient}
}

// Session returns the current in-memory session, or nil.
func (c *Client) Session() *Session { return c.session }

// Token returns the current bearer token, or empty.
func (c *Client) Token() string {
	if c.session == nil {
		return ""
	}
	return c.session.Token
}

// SetToken loads a JWT manually (e.g., received from external OAuth callback).
// Decodes the JWT payload to populate the user fields when possible.
func (c *Client) SetToken(token string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		c.session = &Session{User: User{Role: "authenticated"}, Token: token}
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		c.session = &Session{User: User{Role: "authenticated"}, Token: token}
		return
	}
	var payload struct {
		Sub   string `json:"sub"`
		Email string `json:"email"`
		Role  string `json:"role"`
	}
	_ = json.Unmarshal(raw, &payload)
	if payload.Role == "" {
		payload.Role = "authenticated"
	}
	c.session = &Session{
		User:  User{ID: payload.Sub, Email: payload.Email, Role: payload.Role},
		Token: token,
	}
}

// SignOut clears the in-memory session.
func (c *Client) SignOut() { c.session = nil }

// SocialLoginURL builds the OAuth start URL for a browser flow.
// After auth, the browser is redirected to redirectTo with #token=<jwt>.
func (c *Client) SocialLoginURL(provider, redirectTo string) (string, error) {
	if provider != "google" && provider != "github" {
		return "", errors.New("provider must be 'google' or 'github'")
	}
	return fmt.Sprintf(
		"%s/api/auth/%s/oauth/%s/start?redirectTo=%s",
		c.cfg.URL, c.cfg.ProjectSlug, provider, url.QueryEscape(redirectTo),
	), nil
}

// SignUp registers a new user.
func (c *Client) SignUp(ctx context.Context, email, password, name string) (*SignUpResult, error) {
	body := map[string]interface{}{"email": email, "password": password}
	if name != "" {
		body["name"] = name
	}
	resp, data, err := c.do(ctx, "POST", c.authURL("/register"), nil, body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &AuthError{Message: errorMsg(data, resp.StatusCode), Status: resp.StatusCode}
	}
	r := &SignUpResult{Pending: resp.StatusCode == 202, Message: stringOf(data["message"])}
	if u, ok := data["user"].(map[string]interface{}); ok {
		r.User = userFromMap(u)
	}
	return r, nil
}

// SignIn signs in with email/password and stores the session in memory.
func (c *Client) SignIn(ctx context.Context, email, password string) (*Session, error) {
	resp, data, err := c.do(ctx, "POST", c.authURL("/login"), nil,
		map[string]interface{}{"email": email, "password": password})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		pending := resp.StatusCode == 403
		return nil, &AuthError{
			Message: errorMsg(data, resp.StatusCode),
			Pending: pending,
			Status:  resp.StatusCode,
		}
	}
	u, _ := data["user"].(map[string]interface{})
	tok, _ := data["token"].(string)
	if u == nil || tok == "" {
		return nil, &AuthError{Message: "malformed login response", Status: resp.StatusCode}
	}
	sess := &Session{User: *userFromMap(u), Token: tok}
	c.session = sess
	return sess, nil
}

// GetUser fetches the current user from the server using the stored token.
func (c *Client) GetUser(ctx context.Context) (*User, error) {
	if c.session == nil {
		return nil, &AuthError{Message: "not authenticated"}
	}
	headers := map[string]string{"Authorization": "Bearer " + c.session.Token}
	resp, data, err := c.do(ctx, "GET", c.authURL("/me"), headers, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		if resp.StatusCode == 401 {
			c.session = nil
		}
		return nil, &AuthError{Message: errorMsg(data, resp.StatusCode), Status: resp.StatusCode}
	}
	u, _ := data["user"].(map[string]interface{})
	if u == nil {
		return nil, &AuthError{Message: "malformed me response"}
	}
	user := userFromMap(u)
	c.session = &Session{User: *user, Token: c.session.Token}
	return user, nil
}

// RequestPasswordReset asks for a password reset email.
func (c *Client) RequestPasswordReset(ctx context.Context, email string) error {
	resp, data, err := c.do(ctx, "POST", c.authURL("/forgot-password"), nil,
		map[string]interface{}{"email": email})
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return &AuthError{Message: errorMsg(data, resp.StatusCode), Status: resp.StatusCode}
	}
	return nil
}

// Query runs a SQL query against the project's database. RLS is enforced via
// the current JWT.
func (c *Client) Query(ctx context.Context, sql string, params []interface{}) ([]map[string]interface{}, error) {
	if c.session == nil {
		return nil, &QueryError{Message: "not authenticated; call SignIn first"}
	}
	if params == nil {
		params = []interface{}{}
	}
	headers := map[string]string{
		"x-infraforge-key": c.cfg.APIKey,
		"Authorization":    "Bearer " + c.session.Token,
	}
	resp, data, err := c.do(ctx, "POST",
		fmt.Sprintf("%s/api/query/%s", c.cfg.URL, c.cfg.ProjectSlug),
		headers,
		map[string]interface{}{"query": sql, "params": params},
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, &QueryError{Message: errorMsg(data, resp.StatusCode), Status: resp.StatusCode}
	}
	rows, _ := data["data"].([]interface{})
	out := make([]map[string]interface{}, 0, len(rows))
	for _, r := range rows {
		if m, ok := r.(map[string]interface{}); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// ── internals ────────────────────────────────────────────────────────────────

func (c *Client) authURL(path string) string {
	return fmt.Sprintf("%s/api/auth/%s%s", c.cfg.URL, c.cfg.ProjectSlug, path)
}

func (c *Client) do(
	ctx context.Context,
	method, url string,
	headers map[string]string,
	body interface{},
) (*http.Response, map[string]interface{}, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	data := map[string]interface{}{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &data)
	}
	return resp, data, nil
}

func errorMsg(data map[string]interface{}, status int) string {
	if e, ok := data["error"].(string); ok && e != "" {
		return e
	}
	return fmt.Sprintf("HTTP %d", status)
}

func stringOf(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func userFromMap(m map[string]interface{}) *User {
	u := &User{
		ID:        stringOf(m["id"]),
		Email:     stringOf(m["email"]),
		Role:      stringOf(m["role"]),
		CreatedAt: stringOf(m["created_at"]),
	}
	if u.Role == "" {
		u.Role = "authenticated"
	}
	if md, ok := m["metadata"].(map[string]interface{}); ok {
		u.Metadata = md
	}
	return u
}
