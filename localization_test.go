package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/i18n"
	"github.com/stretchr/testify/require"
)

// TestPluginLoadsOwnCatalogs catches installations that work only when callers manually load auth catalogs.
func TestPluginLoadsOwnCatalogs(t *testing.T) {
	base, err := i18n.Default()
	require.NoError(t, err)
	f := newFixture(t, nil)
	f.s.options.Translator = base
	handler, application := authHandler(t, f, nil)
	for _, tc := range []struct{ locale, want string }{{"en", "Sign in"}, {"ar", "تسجيل الدخول"}} {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/auth/login", nil)
		req.Header.Set("Accept-Language", tc.locale)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		require.Equal(t, 200, response.Code, response.Body.String())
		require.Contains(t, response.Body.String(), tc.want)
	}
	require.Same(t, application.Translator(), app.Resolve[*Service](application).options.Translator)
	_, err = base.Translate(t.Context(), i18n.Message{ID: "auth.ui.sign_in"})
	require.ErrorIs(t, err, i18n.ErrMessageNotFound)
}

// TestAuthLocalizationOverrides catches untranslated built-in UI and auth error text.
func TestAuthLocalizationOverrides(t *testing.T) {
	translator, err := i18n.New(i18n.Options{Catalogs: fstest.MapFS{
		"app.ar.json": {Data: []byte(`{"auth.ui.sign_in":"دخول التطبيق","auth.error.unauthenticated":"يرجى دخول التطبيق"}`)},
		"app.en.json": {Data: []byte(`{"auth.ui.sign_in":"<strong>App login</strong>"}`)},
	}})
	require.NoError(t, err)
	f := newFixture(t, func(o *Options) { o.Translator = translator })
	handler, _ := authHandler(t, f, nil)
	for _, tc := range []struct {
		path, locale, want string
		status             int
	}{
		{"/auth/login", "ar", "دخول التطبيق", 200},
		{"/auth/login", "en", "&lt;strong&gt;App login&lt;/strong&gt;", 200},
		{"/api/auth/me", "ar", "يرجى دخول التطبيق", 401},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://example.com"+tc.path, nil)
		req.Header.Set("Accept-Language", tc.locale)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		body := response.Body.Bytes()
		require.Equal(t, tc.status, response.Code, string(body))
		require.Contains(t, string(body), tc.want)
		if tc.path == "/auth/login" {
			require.Contains(t, string(body), `lang="`+tc.locale+`"`)
			if tc.locale == "ar" {
				require.Contains(t, string(body), `dir="rtl"`)
				require.Contains(t, string(body), `value="email"`)
			}
		} else {
			require.Contains(t, string(body), `"code":"unauthenticated"`)
		}
	}
}
