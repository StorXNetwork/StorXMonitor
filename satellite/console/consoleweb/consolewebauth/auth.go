// Copyright (C) 2019 Storj Labs, Inc.
// See LICENSE for copying information.

package consolewebauth

import (
	"net/http"
	"time"

	"github.com/StorXNetwork/StorXMonitor/satellite/console"
	"github.com/StorXNetwork/StorXMonitor/satellite/console/consoleauth"
)

// CookieSettings variable cookie settings.
type CookieSettings struct {
	Name string
	Path string
}

// CookieAuth handles cookie authorization.
type CookieAuth struct {
	settings              CookieSettings
	presenceSettings      CookieSettings
	ssoStateSettings      CookieSettings
	ssoEmailTokenSettings CookieSettings
	domain                string
}

// NewCookieAuth create new cookie authorization with provided settings.
// presenceSettings names a second, non-HttpOnly cookie carrying no session
// value — it lets the frontend check "is a session active" via document.cookie
// without the real token ever being readable from JS.
func NewCookieAuth(settings, presenceSettings, ssoStateSettings, ssoEmailTokenSettings CookieSettings, domain string) *CookieAuth {
	return &CookieAuth{
		settings:              settings,
		presenceSettings:      presenceSettings,
		ssoStateSettings:      ssoStateSettings,
		ssoEmailTokenSettings: ssoEmailTokenSettings,
		domain:                domain,
	}
}

// GetTokenCandidates returns every parseable session token from request cookies.
// Browsers can send both a leftover pre-HttpOnly cookie and the current HttpOnly
// cookie under the same name; auth must be able to try each value.
func (auth *CookieAuth) GetTokenCandidates(r *http.Request) ([]console.TokenInfo, error) {
	var candidates []console.TokenInfo
	var lastErr error

	for _, cookie := range r.Cookies() {
		if cookie.Name != auth.settings.Name || cookie.Value == "" {
			continue
		}
		token, err := consoleauth.FromBase64URLString(cookie.Value)
		if err != nil {
			lastErr = err
			continue
		}
		candidates = append(candidates, console.TokenInfo{
			Token:     token,
			ExpiresAt: cookie.Expires,
		})
	}
	if len(candidates) > 0 {
		return candidates, nil
	}

	tokenValue := r.Header.Get(auth.settings.Name)
	if tokenValue == "" {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, http.ErrNoCookie
	}

	token, err := consoleauth.FromBase64URLString(tokenValue)
	if err != nil {
		return nil, err
	}
	return []console.TokenInfo{{Token: token}}, nil
}

// GetToken retrieves token from request cookie, or from _tokenKey header (Swagger curl export).
// When duplicate cookies exist, the last parseable value wins so a fresh PKCE login
// is preferred over a leftover pre-HttpOnly cookie.
func (auth *CookieAuth) GetToken(r *http.Request) (console.TokenInfo, error) {
	candidates, err := auth.GetTokenCandidates(r)
	if err != nil {
		return console.TokenInfo{}, err
	}
	return candidates[len(candidates)-1], nil
}

// SetTokenCookie sets the session token cookie — HttpOnly and Secure, so it is
// never readable from JS and never sent over plain HTTP — plus a companion
// presence cookie carrying no session value, which the frontend reads instead
// to check "is a session active".
func (auth *CookieAuth) SetTokenCookie(w http.ResponseWriter, tokenInfo console.TokenInfo) {
	http.SetCookie(w, &http.Cookie{
		Domain:   auth.domain,
		Name:     auth.settings.Name,
		Value:    tokenInfo.Token.String(),
		Path:     auth.settings.Path,
		Expires:  tokenInfo.ExpiresAt,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Domain:   auth.domain,
		Name:     auth.presenceSettings.Name,
		Value:    "1",
		Path:     auth.presenceSettings.Path,
		Expires:  tokenInfo.ExpiresAt,
		HttpOnly: false,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

// expireCookie writes a deletion cookie. Browsers only drop a cookie when name,
// path, domain, Secure, and HttpOnly match the cookie that was stored.
func expireCookie(w http.ResponseWriter, domain, name, path string, httpOnly, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Domain:   domain,
		Name:     name,
		Value:    "",
		Path:     path,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: httpOnly,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
	})
}

// RemoveTokenCookie removes the session token cookie, its presence cookie, and
// the legacy non-HttpOnly / non-Secure variants left from earlier logins.
func (auth *CookieAuth) RemoveTokenCookie(w http.ResponseWriter) {
	expireCookie(w, auth.domain, auth.settings.Name, auth.settings.Path, true, true)
	expireCookie(w, auth.domain, auth.settings.Name, auth.settings.Path, false, false)
	expireCookie(w, auth.domain, auth.settings.Name, auth.settings.Path, false, true)
	if auth.presenceSettings.Name != "" {
		expireCookie(w, auth.domain, auth.presenceSettings.Name, auth.presenceSettings.Path, false, true)
		expireCookie(w, auth.domain, auth.presenceSettings.Name, auth.presenceSettings.Path, false, false)
	}
}

// GetTokenCookieName returns the name of the cookie storing the session token.
func (auth *CookieAuth) GetTokenCookieName() string {
	return auth.settings.Name
}

// SetSSOCookies sets parametrized SSO cookies that are not accessible from js.
func (auth *CookieAuth) SetSSOCookies(w http.ResponseWriter, state, emailToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.ssoStateSettings.Name,
		Path:     auth.ssoStateSettings.Path,
		Value:    state,
		HttpOnly: true,
		Expires:  time.Now().Add(1 * time.Hour),
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     auth.ssoEmailTokenSettings.Name,
		Path:     auth.ssoEmailTokenSettings.Path,
		Value:    emailToken,
		HttpOnly: true,
		Expires:  time.Now().Add(1 * time.Hour),
		SameSite: http.SameSiteLaxMode,
	})
}

// RemoveSSOCookies removes SSO cookies that are not accessible from js.
func (auth *CookieAuth) RemoveSSOCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.ssoStateSettings.Name,
		Path:     auth.ssoStateSettings.Path,
		Value:    "",
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     auth.ssoEmailTokenSettings.Name,
		Path:     auth.ssoEmailTokenSettings.Path,
		Value:    "",
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// GetSSOStateCookieName returns the name of the cookie storing the SSO state.
func (auth *CookieAuth) GetSSOStateCookieName() string {
	return auth.ssoStateSettings.Name
}

// GetSSOEmailTokenCookieName returns the name of the cookie storing the SSO email token.
func (auth *CookieAuth) GetSSOEmailTokenCookieName() string {
	return auth.ssoEmailTokenSettings.Name
}
