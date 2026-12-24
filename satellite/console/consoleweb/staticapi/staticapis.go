package staticapi

import (
	_ "embed"
	"net/http"
)

//go:embed blog-list.json
var blogList []byte

//go:embed user-guideline.html
var userGuideline []byte

//go:embed resources.json
var resources []byte

//go:embed resources-microsoft.json
var resourcesMicrosoft []byte

//go:embed app-resources.json
var appResources []byte

//go:embed user-guideline-for-app.html
var userGuidelineforApp []byte

//go:embed google-backup-guide.html
var googleBackupGuide []byte

//go:embed microsoft-backup-guide.html
var microsoftBackupGuide []byte

//go:embed corporate-mail-backup-guide.html
var corporateMailBackupGuide []byte

//go:embed signup-guide.html
var signupGuide []byte

//go:embed cyberls-signup-guide.html
var cyberlsSignupGuide []byte

//go:embed cyberls-login-guide.html
var cyberlsLoginGuide []byte

//go:embed cyberls-google-connect-guide.html
var cyberlsGoogleConnectGuide []byte

//go:embed cyberls-google-connect-personal-guide.html
var cyberlsGoogleConnectPersonalGuide []byte

//go:embed cyberls-domain-wide-delegation-guide.html
var cyberlsDomainWideDelegationGuide []byte

//go:embed cyberls-2fa-guide.html
var cyberls2FAGuide []byte

//go:embed cyberls-storage-node-shell-guide.html
var cyberlsStorageNodeShellGuide []byte

//go:embed cyberls-google-restore-guide.html
var cyberlsGoogleRestoreGuide []byte

//go:embed cyberls-google-share-access-guide.html
var cyberlsGoogleShareAccessGuide []byte

//go:embed cyberls-ms-signup-guide.html
var cyberlsMSSignupGuide []byte

//go:embed cyberls-ms-login-guide.html
var cyberlsMSLoginGuide []byte

//go:embed cyberls-ms-2fa-guide.html
var cyberlsMS2FAGuide []byte

//go:embed cyberls-ms-account-addition-guide.html
var cyberlsMSAccountAdditionGuide []byte

//go:embed cyberls-ms-invite-guide.html
var cyberlsMSInviteGuide []byte

// HandleResources returns curated help links for the web console or mobile app.
//
// @Summary      List help resources
// @Description  **Full route:** `GET /resources-list` (server root, not under `/api/v0`).
//
// Returns a JSON array of resource cards (guides, blogs, contact). Pass `app=true` for the mobile app list (fewer entries, app-specific usage guideline link).
// Pass `provider=microsoft` for CyberLs Microsoft resources; default / `provider=google` returns Google CyberLs resources.
// @Tags         static-api
// @Produce      json
// @Param        app       query  bool    false  "If true, returns app-specific resources (app-resources.json)"
// @Param        provider  query  string  false  "google (default) or microsoft"
// @Success      200  {array}   StaticResourceItemSwagger
// @Router       /resources-list [get]
func HandleResources(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.URL.Query().Get("app") == "true" {
		w.Write(appResources)
		return
	}

	switch r.URL.Query().Get("provider") {
	case "microsoft", "ms", "office365", "outlook":
		w.Write(resourcesMicrosoft)
	default:
		w.Write(resources)
	}
}

// HandleBlogList returns featured Medium blog posts for the console resources page.
//
// @Summary      List featured blogs
// @Description  **Full route:** `GET /blog-list` (server root, not under `/api/v0`).
//
// Public JSON feed of blog cards (image, title, description, author, date, link).
// @Tags         static-api
// @Produce      json
// @Success      200  {array}   StaticBlogItemSwagger
// @Router       /blog-list [get]
func HandleBlogList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(blogList)
}

// HandleUserGuidelineforApp returns the mobile app usage guideline HTML page.
//
// @Summary      Mobile app usage guideline
// @Description  **Full route:** `GET /user-guideline-for-app` (server root, not under `/api/v0`).
//
// Serves embedded HTML documentation for the StorX mobile app (vaults, sharing, etc.).
// @Tags         static-api
// @Produce      html
// @Success      200  {string}  string  "HTML usage guideline page"
// @Router       /user-guideline-for-app [get]
func HandleUserGuidelineforApp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.Write(userGuidelineforApp)
}

// HandleGuides returns an HTML documentation guide selected by query parameter.
//
// @Summary      Get documentation guide
// @Description  **Full route:** `GET /guides` (server root, not under `/api/v0`).
//
// Serves embedded HTML guides. Use the `type` query parameter to select which guide to return.
// Active CyberLs guides: Google (cyberls-signup, cyberls-login, cyberls-google-connect, cyberls-google-connect-personal, cyberls-domain-wide-delegation, cyberls-2fa, cyberls-storage-node-shell, cyberls-google-share-access, cyberls-google-restore)
// and Microsoft (cyberls-ms-signup, cyberls-ms-login, cyberls-ms-2fa, cyberls-ms-account-addition, cyberls-ms-invite).
// Guide screenshots are served from `/static/resources/cyberls-*` (e.g. `/static/resources/cyberls-ms-signup/img-1.png`).
// @Tags         static-api
// @Produce      html
// @Param        type  query  string  true  "Guide identifier"  Enums(cyberls-signup, cyberls-login, cyberls-google-connect, cyberls-google-connect-personal, cyberls-domain-wide-delegation, cyberls-2fa, cyberls-storage-node-shell, cyberls-google-share-access, cyberls-google-restore, cyberls-ms-signup, cyberls-ms-login, cyberls-ms-2fa, cyberls-ms-account-addition, cyberls-ms-invite)
// @Success      200   {string}  string  "HTML guide page"
// @Failure      404   {string}  string  "Guide not found"
// @Failure      405   {string}  string  "Method Not Allowed"
// @Router       /guides [get]
func HandleGuides(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=UTF-8")

	switch r.URL.Query().Get("type") {
	case "cyberls-signup":
		w.Write(cyberlsSignupGuide)

	case "cyberls-login":
		w.Write(cyberlsLoginGuide)

	case "cyberls-google-connect":
		w.Write(cyberlsGoogleConnectGuide)

	case "cyberls-google-connect-personal":
		w.Write(cyberlsGoogleConnectPersonalGuide)

	case "cyberls-domain-wide-delegation":
		w.Write(cyberlsDomainWideDelegationGuide)

	case "cyberls-2fa":
		w.Write(cyberls2FAGuide)

	case "cyberls-storage-node-shell":
		w.Write(cyberlsStorageNodeShellGuide)

	case "cyberls-google-share-access":
		w.Write(cyberlsGoogleShareAccessGuide)

	case "cyberls-google-restore":
		w.Write(cyberlsGoogleRestoreGuide)

	case "cyberls-ms-signup":
		w.Write(cyberlsMSSignupGuide)

	case "cyberls-ms-login":
		w.Write(cyberlsMSLoginGuide)

	case "cyberls-ms-2fa":
		w.Write(cyberlsMS2FAGuide)

	case "cyberls-ms-account-addition":
		w.Write(cyberlsMSAccountAdditionGuide)

	case "cyberls-ms-invite":
		w.Write(cyberlsMSInviteGuide)

	// Old templates — commented out until new guides are added.
	// case "usage-guideline":
	// 	w.Write(userGuideline)
	//
	// case "google-backup":
	// 	w.Write(googleBackupGuide)
	//
	// case "microsoft-backup":
	// 	w.Write(microsoftBackupGuide)
	//
	// case "corporate-mail-backup":
	// 	w.Write(corporateMailBackupGuide)
	//
	// case "signup":
	// 	w.Write(signupGuide)

	default:
		http.Error(w, "Guide not found", http.StatusNotFound)
	}
}
