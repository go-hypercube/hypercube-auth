package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-hypercube/go-hypercube/web/webtest"
	"github.com/stretchr/testify/require"
)

// TestTestingHelpersRealCredentialsParallel exercises real credentials and isolated SQL/session/notification state.
func TestTestingHelpersRealCredentialsParallel(t *testing.T) {
	for range 3 {
		t.Run("isolated", func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, nil)
			handler, application := authHandler(t, f, func(o *Options) { o.UI = false })
			registered := f.register(t, "same@example.com", BearerGuard)
			login := webtest.Do(t, handler, webtest.JSONRequest(t, http.MethodPost, "http://example.test/api/auth/login", map[string]string{"kind": "email", "value": "same@example.com", "password": testPassword}))
			require.True(t, webtest.AssertStatus(t, login, http.StatusOK))
			var result Result
			must(t, json.Unmarshal(login.Body.Bytes(), &result))
			require.NotEmpty(t, result.Tokens.AccessToken)
			require.Equal(t, registered.Principal.UserID, result.Principal.UserID)
			me := func(token string) *httptest.ResponseRecorder {
				return webtest.Do(t, handler, webtest.WithBearer(httptest.NewRequest(http.MethodGet, "http://example.test/api/auth/me", nil), token))
			}
			require.True(t, webtest.AssertStatus(t, me(result.Tokens.AccessToken), http.StatusOK))
			require.True(t, webtest.AssertStatus(t, me("invalid"), http.StatusUnauthorized))
			require.NoError(t, application.Cache().Set(t.Context(), "same", t.Name(), 0))

			other := newFixture(t, nil)
			otherHandler, otherApp := authHandler(t, other, nil)
			require.NotSame(t, application.DB(), otherApp.DB())
			require.True(t, webtest.AssertStatus(t, webtest.Do(t, otherHandler, webtest.WithBearer(httptest.NewRequest(http.MethodGet, "http://example.test/api/auth/me", nil), result.Tokens.AccessToken)), http.StatusUnauthorized))
			var count int
			must(t, other.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM auth_users").Scan(&count))
			require.Zero(t, count)
			require.Empty(t, other.messages)
			has, err := otherApp.Cache().Has(t.Context(), "same")
			must(t, err)
			require.False(t, has)

			bootstrap := webtest.Do(t, handler, httptest.NewRequest(http.MethodGet, "http://example.test/auth/csrf", nil))
			require.True(t, webtest.AssertStatus(t, bootstrap, http.StatusOK))
			var csrf map[string]string
			must(t, json.Unmarshal(bootstrap.Body.Bytes(), &csrf))
			require.NotEmpty(t, csrf["csrf_token"])
			cookies := bootstrap.Result().Cookies()
			browserLogin := func(token string) *httptest.ResponseRecorder {
				req := webtest.WithCookies(webtest.JSONRequest(t, http.MethodPost, "http://example.test/auth/login", map[string]string{"kind": "email", "value": "same@example.com", "password": testPassword}), cookies...)
				if token != "" {
					req = webtest.WithCSRF(req, token)
				}
				return webtest.Do(t, handler, req)
			}
			require.True(t, webtest.AssertStatus(t, browserLogin(""), http.StatusForbidden))
			browser := browserLogin(csrf["csrf_token"])
			require.True(t, webtest.AssertStatus(t, browser, http.StatusOK))
			cookies = append(cookies, browser.Result().Cookies()...)
			browserMe := func() *httptest.ResponseRecorder {
				return webtest.Do(t, handler, webtest.WithCookies(httptest.NewRequest(http.MethodGet, "http://example.test/auth/me", nil), cookies...))
			}
			require.True(t, webtest.AssertStatus(t, browserMe(), http.StatusOK))
			require.True(t, webtest.AssertStatus(t, webtest.Do(t, handler, webtest.WithCookies(httptest.NewRequest(http.MethodGet, "http://example.test/api/auth/me", nil), cookies...)), http.StatusUnauthorized))
			bootstrap = webtest.Do(t, handler, webtest.WithCookies(httptest.NewRequest(http.MethodGet, "http://example.test/auth/csrf", nil), cookies...))
			must(t, json.Unmarshal(bootstrap.Body.Bytes(), &csrf))
			logout := webtest.WithCSRF(webtest.WithCookies(webtest.JSONRequest(t, http.MethodPost, "http://example.test/auth/logout", map[string]string{}), cookies...), csrf["csrf_token"])
			require.True(t, webtest.AssertStatus(t, webtest.Do(t, handler, logout), http.StatusOK))
			// Replay the previous browser cookie after revocation.
			require.True(t, webtest.AssertStatus(t, browserMe(), http.StatusUnauthorized))
			logout = webtest.WithBearer(webtest.JSONRequest(t, http.MethodPost, "http://example.test/api/auth/logout", map[string]string{}), result.Tokens.AccessToken)
			require.True(t, webtest.AssertStatus(t, webtest.Do(t, handler, logout), http.StatusOK))
			require.True(t, webtest.AssertStatus(t, me(result.Tokens.AccessToken), http.StatusUnauthorized))
		})
	}
}
