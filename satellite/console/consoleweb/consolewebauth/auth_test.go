// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package consolewebauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/StorXNetwork/StorXMonitor/satellite/console"
	"github.com/StorXNetwork/StorXMonitor/satellite/console/consoleauth"
)

func TestGetTokenPrefersLastParseableCookie(t *testing.T) {
	auth := NewCookieAuth(
		CookieSettings{Name: "_tokenKey", Path: "/"},
		CookieSettings{Name: "_hasSession", Path: "/"},
		CookieSettings{Name: "sso_state", Path: "/"},
		CookieSettings{Name: "sso_email_token", Path: "/"},
		"",
	)

	stale := consoleauth.Token{Payload: []byte("stale-session-id-bytes-32!!")}
	fresh := consoleauth.Token{Payload: []byte("fresh-session-id-bytes-32!!")}

	req := httptest.NewRequest(http.MethodGet, "/api/v0/auth/account", nil)
	req.AddCookie(&http.Cookie{Name: "_tokenKey", Value: stale.String()})
	req.AddCookie(&http.Cookie{Name: "_tokenKey", Value: fresh.String()})

	got, err := auth.GetToken(req)
	require.NoError(t, err)
	require.Equal(t, fresh.String(), got.Token.String())

	candidates, err := auth.GetTokenCandidates(req)
	require.NoError(t, err)
	require.Len(t, candidates, 2)
}

func TestRemoveTokenCookieExpiresLegacyAndPKCECookies(t *testing.T) {
	auth := NewCookieAuth(
		CookieSettings{Name: "_tokenKey", Path: "/"},
		CookieSettings{Name: "_hasSession", Path: "/"},
		CookieSettings{Name: "sso_state", Path: "/"},
		CookieSettings{Name: "sso_email_token", Path: "/"},
		"",
	)

	rec := httptest.NewRecorder()
	auth.SetTokenCookie(rec, console.TokenInfo{
		Token:     consoleauth.Token{Payload: []byte("fresh-session-id-bytes-32!!")},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	require.NotEmpty(t, rec.Result().Cookies())

	clear := httptest.NewRecorder()
	auth.RemoveTokenCookie(clear)

	var tokenClears, presenceClears int
	for _, cookie := range clear.Result().Cookies() {
		require.True(t, cookie.Expires.Equal(time.Unix(0, 0)) || cookie.MaxAge < 0)
		switch cookie.Name {
		case "_tokenKey":
			tokenClears++
		case "_hasSession":
			presenceClears++
		}
	}
	require.GreaterOrEqual(t, tokenClears, 2)
	require.GreaterOrEqual(t, presenceClears, 1)
}
