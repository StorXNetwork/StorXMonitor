// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package consoleapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/StorXNetwork/StorXMonitor/private/web"
	"github.com/StorXNetwork/StorXMonitor/satellite/analytics"
	"github.com/StorXNetwork/StorXMonitor/satellite/console"
	"github.com/StorXNetwork/StorXMonitor/satellite/console/consoleweb/consoleapi/socialmedia"
)

// MicrosoftBackupAuth handles combined Microsoft OAuth register-or-login for Microsoft Backup.
//
// @Summary      Microsoft Backup auth (register or login)
// @Description  **Route:** `POST /api/v0/auth/microsoft-backup` (preferred — `code`/`code_verifier`/`state` in a JSON body, so the PKCE verifier and auth code never appear in a URL, server access log, or Referer header) or `GET` (legacy — same fields as query params, kept for compatibility). Same pattern as `GET /auth/google-backup`: UI builds the Microsoft authorize URL client-side (`OUTLOOK_CLIENT_ID`, frontend origin as `redirect_uri`, `MicrosoftBackupScopes`, `prompt=consent`, `offline_access`), then calls back here with OAuth `code`. `redirect_uri` on token exchange is derived server-side from request Host (or `OUTLOOK_OAUTH_REDIRECT_URL_MICROSOFT_BACKUP`). MSAL JWT-as-code still works for login but will not yield refresh_token. Personal vs work/school, tenant, and admin roles come from Backup-Tools account detection (`GET /microsoft/account/detect`); Satellite does not classify accounts locally. Returns `action`, `token`, `onboarding`, and `microsoft_backup` (Backup-Tools contract: `account_type`, `workspace_kind`, `tenant_id`, `tenant_name`, `is_admin`, `admin_roles`, plus `email` and `has_refresh_token`). `account_type` is `work_account` for every work/school account (admins included, see `is_admin`) until admin consent grants app-only access. Pending-deletion accounts get `account_pending_deletion`. Sets session cookie.
// @Tags         microsoft-backup-onboarding
// @Produce      json
// @Param        code          query  string  false  "(GET only) Microsoft OAuth authorization code (preferred) or MSAL idToken/accessToken"
// @Param        code_verifier query  string  false  "(GET only) PKCE code_verifier matching the code_challenge sent on the authorize URL"
// @Param        state         query  string  false  "(GET only) OAuth state (UTM / verifier payload)"
// @Param        zoho-insert  query  bool    false  "When true, inserts CRM lead in Zoho"
// @Param        body         body   MicrosoftBackupAuthRequest  false  "(POST only) code / code_verifier / state"
// @Success      200          {object}  MicrosoftBackupAuthSuccess  "Set-Cookie: _tokenKey"
// @Failure      500          {object}  MicrosoftBackupAuthError
// @Router       /auth/microsoft-backup [post]
func (a *Auth) MicrosoftBackupAuth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var err error
	defer mon.Task()(&ctx)(&err)

	if r.Method == http.MethodPost {
		if err := mergeMicrosoftBackupAuthBodyIntoQuery(r); err != nil {
			a.writeMicrosoftBackupAuthError(w, "Invalid request body!")
			return
		}
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		a.writeMicrosoftBackupAuthError(w, "Authorization code not provided!")
		return
	}

	codeVerifier := r.URL.Query().Get("code_verifier")

	redirectURI := socialmedia.ResolveMicrosoftBackupOrigin(r)
	session, err := socialmedia.ResolveMicrosoftAuth(code, redirectURI, codeVerifier)
	if err != nil {
		a.log.Error("microsoft-backup: microsoft token resolve failed",
			zap.Bool("zoho_insert", r.URL.Query().Has("zoho-insert")),
			zap.Int("code_len", len(code)),
			zap.Error(err),
		)
		a.writeMicrosoftBackupAuthError(w, "Error getting token from Microsoft!")
		return
	}

	a.microsoftBackupAuthFromMicrosoft(w, r, session)
}

// MicrosoftBackupAuthRequest is the POST body for MicrosoftBackupAuth.
type MicrosoftBackupAuthRequest struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
	State        string `json:"state"`
}

// mergeMicrosoftBackupAuthBodyIntoQuery reads code/code_verifier/state from a JSON POST
// body and folds them into r.URL's query values, so the rest of the handler (and the
// query-param reads in completeMicrosoftBackupRegister) work unchanged for both methods.
func mergeMicrosoftBackupAuthBodyIntoQuery(r *http.Request) error {
	var body MicrosoftBackupAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return err
	}
	q := r.URL.Query()
	if body.Code != "" {
		q.Set("code", body.Code)
	}
	if body.CodeVerifier != "" {
		q.Set("code_verifier", body.CodeVerifier)
	}
	if body.State != "" {
		q.Set("state", body.State)
	}
	r.URL.RawQuery = q.Encode()
	return nil
}

func (a *Auth) microsoftBackupAuthFromMicrosoft(w http.ResponseWriter, r *http.Request, session *socialmedia.MicrosoftAuthSession) {
	ctx := r.Context()

	if session == nil || session.User == nil || session.User.Email == "" {
		a.writeMicrosoftBackupAuthError(w, "Error getting user details from Microsoft!")
		return
	}

	msUser := session.User
	tokens := session.Tokens
	if tokens == nil {
		tokens = &socialmedia.MicrosoftOauthToken{}
	}

	verified, unverified, err := a.service.GetUserByEmailWithUnverified_google(ctx, msUser.Email)
	if err != nil && !console.ErrEmailNotFound.Has(err) {
		a.writeMicrosoftBackupAuthError(w, "Error getting user details from system!")
		return
	}

	// Soft-deleted accounts must never enter register/CreateProject.
	if verified == nil {
		verified = pendingDeletionUserFromUnverified(unverified)
	}

	if verified != nil {
		a.completeMicrosoftBackupLogin(w, r, ctx, verified, msUser, tokens)
		return
	}

	a.completeMicrosoftBackupRegister(w, r, ctx, msUser, tokens, unverified)
}

func (a *Auth) completeMicrosoftBackupRegister(w http.ResponseWriter, r *http.Request, ctx context.Context, msUser *socialmedia.MicrosoftUserResult, tokens *socialmedia.MicrosoftOauthToken, unverified []console.User) {
	state := r.URL.Query().Get("state")
	verifier := socialmedia.NewVerifierDataFromString(state)
	if r.URL.Query().Has("zoho-insert") {
		a.log.Debug("inserting lead in Zoho CRM")
		go zohoInsertLead(context.Background(), msUser.Name, msUser.Email, a.log, verifier)
	}

	var user *console.User
	if len(unverified) > 0 {
		user = &unverified[0]
	} else {
		secret, err := console.RegistrationSecretFromBase64("")
		if err != nil {
			a.writeMicrosoftBackupAuthError(w, "Error creating secret!")
			return
		}

		ip, err := web.GetRequestIP(r)
		if err != nil {
			a.writeMicrosoftBackupAuthError(w, "Error getting IP!")
			return
		}

		var utmParams *console.UtmParams
		if verifier != nil {
			utmParams = &console.UtmParams{
				UtmTerm:     verifier.UTMTerm,
				UtmContent:  verifier.UTMContent,
				UtmSource:   verifier.UTMSource,
				UtmMedium:   verifier.UTMMedium,
				UtmCampaign: verifier.UTMCampaign,
			}
		}

		fullName := registrationFullName(msUser.Name, msUser.Email)
		user, err = a.service.CreateUser(ctx,
			console.CreateUser{
				FullName:  fullName,
				Email:     msUser.Email,
				Status:    1,
				IP:        ip,
				Source:    "Microsoft",
				UtmParams: utmParams,
			},
			secret, true,
		)
		if err != nil {
			a.log.Error("microsoft-backup: create user failed",
				zap.String("email", msUser.Email),
				zap.String("display_name", msUser.Name),
				zap.String("full_name", fullName),
				zap.Error(err),
			)
			a.writeMicrosoftBackupAuthError(w, "Error creating user!")
			return
		}

		referrer := r.URL.Query().Get("referrer")
		if referrer == "" {
			referrer = r.Referer()
		}
		hubspotUTK := ""
		hubspotCookie, err := r.Cookie("hubspotutk")
		if err == nil {
			hubspotUTK = hubspotCookie.Value
		}

		trackCreateUserFields := analytics.TrackCreateUserFields{
			ID:           user.ID,
			AnonymousID:  loadSession(r),
			FullName:     user.FullName,
			Email:        user.Email,
			Type:         analytics.Personal,
			OriginHeader: r.Header.Get("Origin"),
			Referrer:     referrer,
			HubspotUTK:   hubspotUTK,
			UserAgent:    string(user.UserAgent),
		}
		if user.IsProfessional {
			trackCreateUserFields.Type = analytics.Professional
			trackCreateUserFields.EmployeeCount = user.EmployeeCount
			trackCreateUserFields.CompanyName = user.CompanyName
			trackCreateUserFields.JobTitle = user.Position
			trackCreateUserFields.HaveSalesContact = user.HaveSalesContact
		}
		a.analytics.TrackCreateUser(trackCreateUserFields)
	}

	sessionToken, err := a.issueSessionTokenForGoogleUser(ctx, msUser.Email, "", w, r)
	if err != nil {
		a.writeMicrosoftBackupAuthError(w, "Error creating session token!")
		return
	}

	if a.mailService != nil {
		a.sendRegistrationWelcomeEmail(ctx, user.Email, user.FullName)
	}

	authed := console.WithUser(ctx, user)

	project, err := a.service.CreateProject(authed, console.UpsertProjectInfo{
		Name:             "My Project",
		ManagePassphrase: true,
	})
	if err != nil {
		a.log.Error("microsoft-backup: create default project failed",
			zap.String("email", user.Email),
			zap.Error(err),
		)
		a.writeMicrosoftBackupAuthError(w, "Error creating default project!")
		return
	}
	a.log.Info("Default Project Name: " + project.Name)

	if err := a.service.InitMicrosoftBackupOnboarding(authed); err != nil {
		a.log.Warn("failed to init microsoft backup onboarding status", zap.Error(err))
	}

	microsoftBackup := a.storeMicrosoftBackupSignIn(authed, msUser, tokens, sessionToken)

	onboarding, err := a.service.GetMicrosoftBackupOnboarding(authed)
	if err != nil {
		a.log.Warn("failed to read onboarding after microsoft registration", zap.Error(err))
		onboarding = console.MicrosoftBackupOnboardingAPI{
			OnboardingStart:  true,
			OnboardingEnd:    false,
			OnboardingStep:   console.OnboardingStepMicrosoftBackupPending,
			OnboardingStatus: console.OnboardingStatusPending,
		}
	}

	a.service.RecordUserAudit(authed, "AUTH_MICROSOFT_BACKUP", "Microsoft Backup", "Microsoft Backup registration completed", nil)
	a.writeMicrosoftBackupAuthSuccess(w, socialmedia.MicrosoftAuthActionRegistered, sessionToken, onboarding, microsoftBackup)
}

func (a *Auth) completeMicrosoftBackupLogin(w http.ResponseWriter, r *http.Request, ctx context.Context, user *console.User, msUser *socialmedia.MicrosoftUserResult, tokens *socialmedia.MicrosoftOauthToken) {
	sessionToken, err := a.issueSessionTokenForGoogleUser(ctx, msUser.Email, "", w, r)
	if err != nil {
		a.writeMicrosoftBackupAuthError(w, "Error creating session token!")
		return
	}

	authed := console.WithUser(ctx, user)

	// Pending deletion: do not refresh credentials / onboarding — UI must cancel first.
	if user.Status == console.PendingDeletion {
		pending, deleteAt, pendingErr := a.service.GetAccountPendingDeletionInfo(authed)
		if pendingErr != nil {
			a.log.Warn("failed to load pending deletion info at microsoft-backup login", zap.Error(pendingErr))
			pending = true
		}
		a.service.RecordUserAudit(authed, "AUTH_MICROSOFT_BACKUP", "Microsoft Backup", "Microsoft Backup login while pending deletion", nil)
		a.writeMicrosoftBackupAuthSuccessWithPending(w, socialmedia.MicrosoftAuthActionLoggedIn, sessionToken, console.MicrosoftBackupOnboardingAPI{}, nil, pending, deleteAt)
		return
	}

	var microsoftBackup map[string]interface{}
	hasFreshTokens := strings.TrimSpace(tokens.Access_token) != "" || strings.TrimSpace(tokens.Refresh_token) != ""
	if hasFreshTokens {
		microsoftBackup = a.storeMicrosoftBackupSignIn(authed, msUser, tokens, sessionToken)
	} else {
		backupPayload, backupErr := a.service.LoadMicrosoftBackupAtLogin(authed)
		if backupErr != nil {
			a.log.Warn("failed to load microsoft backup credentials at login", zap.Error(backupErr))
		} else {
			microsoftBackup = backupPayload
		}
	}

	onboarding, err := a.service.GetMicrosoftBackupOnboarding(authed)
	if err != nil {
		a.log.Warn("failed to read onboarding at microsoft login", zap.Error(err))
		onboarding = console.MicrosoftBackupOnboardingAPI{}
	}
	if err := a.service.EnsureInviteeMicrosoftOnboardingSkipped(authed); err != nil {
		a.log.Warn("failed to skip microsoft onboarding for invitee at login", zap.Error(err))
	} else if onboarding.OnboardingStatus != console.OnboardingStatusCompleted {
		if refreshed, rErr := a.service.GetMicrosoftBackupOnboarding(authed); rErr == nil {
			onboarding = refreshed
		}
	}

	a.service.RecordUserAudit(authed, "AUTH_MICROSOFT_BACKUP", "Microsoft Backup", "Microsoft Backup login completed", nil)
	a.writeMicrosoftBackupAuthSuccess(w, socialmedia.MicrosoftAuthActionLoggedIn, sessionToken, onboarding, microsoftBackup)
}

// storeMicrosoftBackupSignIn stores the sign-in's Microsoft credential and returns the microsoft_backup
// response block. A store failure does not fail sign-in; the block then carries email and has_refresh_token.
func (a *Auth) storeMicrosoftBackupSignIn(authed context.Context, msUser *socialmedia.MicrosoftUserResult, tokens *socialmedia.MicrosoftOauthToken, sessionToken string) map[string]interface{} {
	result, err := a.service.RegisterMicrosoftBackupCredential(authed, microsoftBackupSignIn(msUser, tokens), sessionToken)
	if err != nil {
		a.log.Warn("failed to register microsoft backup credentials", zap.Error(err))
		return microsoftBackupPayload(msUser, tokens)
	}
	return console.MicrosoftBackupRegistrationPayload(result)
}

func microsoftBackupSignIn(msUser *socialmedia.MicrosoftUserResult, tokens *socialmedia.MicrosoftOauthToken) console.MicrosoftBackupSignIn {
	return console.MicrosoftBackupSignIn{
		AccountID:         socialmedia.MicrosoftAccountIDFromTokens(tokens, msUser.Id),
		Email:             msUser.Email,
		TenantID:          msUser.TenantID,
		AccessToken:       tokens.Access_token,
		RefreshToken:      tokens.Refresh_token,
		AccessTokenExpiry: tokens.ExpiresAt,
	}
}

func microsoftBackupPayload(msUser *socialmedia.MicrosoftUserResult, tokens *socialmedia.MicrosoftOauthToken) map[string]interface{} {
	return map[string]interface{}{
		"email":             msUser.Email,
		"has_refresh_token": strings.TrimSpace(tokens.Refresh_token) != "",
	}
}

func (a *Auth) writeMicrosoftBackupAuthSuccess(w http.ResponseWriter, action, sessionToken string, onboarding console.MicrosoftBackupOnboardingAPI, microsoftBackup map[string]interface{}) {
	a.writeMicrosoftBackupAuthSuccessWithPending(w, action, sessionToken, onboarding, microsoftBackup, false, nil)
}

func (a *Auth) writeMicrosoftBackupAuthSuccessWithPending(w http.ResponseWriter, action, sessionToken string, onboarding console.MicrosoftBackupOnboardingAPI, microsoftBackup map[string]interface{}, accountPendingDeletion bool, deleteAt *time.Time) {
	w.Header().Set("Content-Type", "application/json")
	payload := map[string]interface{}{
		"success":    true,
		"action":     action,
		"token":      sessionToken,
		"onboarding": onboarding,
	}
	if microsoftBackup != nil {
		payload["microsoft_backup"] = microsoftBackup
	}
	if accountPendingDeletion {
		payload["account_pending_deletion"] = true
		if deleteAt != nil {
			payload["delete_at"] = deleteAt.UTC()
		}
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func (a *Auth) writeMicrosoftBackupAuthError(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success": false,
		"error":   message,
	})
}
