// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package staticapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandleGuides(t *testing.T) {
	tests := []struct {
		name         string
		method       string
		guideType    string
		wantStatus   int
		wantContains string
	}{
		{
			name:         "google workspace connect guide",
			method:       http.MethodGet,
			guideType:    "cyberls-google-connect",
			wantStatus:   http.StatusOK,
			wantContains: "How to Connect Google Workspace Account in CyberLs",
		},
		{
			name:         "google personal connect guide",
			method:       http.MethodGet,
			guideType:    "cyberls-google-connect-personal",
			wantStatus:   http.StatusOK,
			wantContains: "How to Connect Personal Google Account in CyberLs",
		},
		{
			name:         "google share access guide",
			method:       http.MethodGet,
			guideType:    "cyberls-google-share-access",
			wantStatus:   http.StatusOK,
			wantContains: "Share Access",
		},
		{
			name:         "google restore guide",
			method:       http.MethodGet,
			guideType:    "cyberls-google-restore",
			wantStatus:   http.StatusOK,
			wantContains: "How to restore Google data in CyberLs",
		},
		{
			name:         "google signup guide still served",
			method:       http.MethodGet,
			guideType:    "cyberls-signup",
			wantStatus:   http.StatusOK,
			wantContains: "How to signup in the CyberLs",
		},
		{
			name:         "unknown guide type",
			method:       http.MethodGet,
			guideType:    "cyberls-unknown-guide",
			wantStatus:   http.StatusNotFound,
			wantContains: "Guide not found",
		},
		{
			name:         "non GET is rejected",
			method:       http.MethodPost,
			guideType:    "cyberls-google-restore",
			wantStatus:   http.StatusMethodNotAllowed,
			wantContains: "Method Not Allowed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/guides?type="+tt.guideType, nil)
			rec := httptest.NewRecorder()
			HandleGuides(rec, req)

			res := rec.Result()
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if res.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", res.StatusCode, tt.wantStatus, body)
			}
			if !strings.Contains(string(body), tt.wantContains) {
				t.Fatalf("body does not contain %q", tt.wantContains)
			}
		})
	}
}

func TestResourcesList(t *testing.T) {
	tests := []struct {
		name     string
		provider string
		wantLink string
		wantName string
		wantHas  bool
	}{
		{
			name:     "google resources include workspace connect guide",
			provider: "",
			wantLink: "/guides?type=cyberls-google-connect",
			wantName: "How to Connect Google Workspace Account in CyberLs",
			wantHas:  true,
		},
		{
			name:     "google resources include personal connect guide",
			provider: "",
			wantLink: "/guides?type=cyberls-google-connect-personal",
			wantName: "How to Connect Personal Google Account in CyberLs",
			wantHas:  true,
		},
		{
			name:     "google resources include share access guide",
			provider: "",
			wantLink: "/guides?type=cyberls-google-share-access",
			wantName: "Share Access in CyberLs",
			wantHas:  true,
		},
		{
			name:     "google resources include restore guide",
			provider: "",
			wantLink: "/guides?type=cyberls-google-restore",
			wantName: "How to Restore Google Data in CyberLs",
			wantHas:  true,
		},
		{
			name:     "microsoft resources do not include google personal connect guide",
			provider: "microsoft",
			wantLink: "/guides?type=cyberls-google-connect-personal",
			wantHas:  false,
		},
		{
			name:     "microsoft resources do not include google share access guide",
			provider: "microsoft",
			wantLink: "/guides?type=cyberls-google-share-access",
			wantHas:  false,
		},
		{
			name:     "microsoft resources do not include google restore guide",
			provider: "microsoft",
			wantLink: "/guides?type=cyberls-google-restore",
			wantHas:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			url := "/resources-list"
			if tt.provider != "" {
				url += "?provider=" + tt.provider
			}
			req := httptest.NewRequest(http.MethodGet, url, nil)
			rec := httptest.NewRecorder()
			HandleResources(rec, req)

			res := rec.Result()
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", res.StatusCode, http.StatusOK)
			}

			var items []struct {
				Name string `json:"name"`
				Link string `json:"link"`
			}
			if err := json.NewDecoder(res.Body).Decode(&items); err != nil {
				t.Fatalf("decode resources: %v", err)
			}

			found := false
			for _, item := range items {
				if item.Link == tt.wantLink {
					found = true
					if tt.wantName != "" && item.Name != tt.wantName {
						t.Fatalf("resource name = %q, want %q", item.Name, tt.wantName)
					}
					break
				}
			}
			if found != tt.wantHas {
				t.Fatalf("found resource %q = %v, want %v", tt.wantLink, found, tt.wantHas)
			}
		})
	}
}

func TestGooglePersonalConnectGuideIncludesDocSteps(t *testing.T) {
	html := string(cyberlsGoogleConnectPersonalGuide)
	tests := []struct {
		name string
		text string
	}{
		{name: "title", text: "How to Connect Personal Google Account in CyberLs"},
		{name: "section", text: "Add Personal Account"},
		{name: "login", text: "Login to the CyberLs"},
		{name: "users and groups", text: "Once you are in the dashboard from the sidebar select"},
		{name: "connect account", text: "Once you are in the “User &amp; Groups” you will find the Connect Account."},
		{name: "authenticate personal", text: "Authenticate your personal google account."},
		{name: "service selection", text: "You will be taken to the Service selection pop up"},
		{name: "policy", text: "policy selection or policy Creation"},
		{name: "autosync", text: "Now select the Auto sync Intervals for CyberLs to continuously backup your google data"},
		{name: "updated list", text: "you can see the list updated in the User and"},
		{name: "screenshot 1", text: "/static/resources/cyberls-google-connect-personal/img-1.png"},
		{name: "screenshot 2", text: "/static/resources/cyberls-google-connect-personal/img-2.png"},
		{name: "screenshot 3", text: "/static/resources/cyberls-google-connect-personal/img-3.png"},
		{name: "screenshot 4", text: "/static/resources/cyberls-google-connect-personal/img-4.png"},
		{name: "screenshot 5", text: "/static/resources/cyberls-google-connect-personal/img-5.png"},
		{name: "screenshot 6", text: "/static/resources/cyberls-google-connect-personal/img-6.png"},
		{name: "screenshot 7", text: "/static/resources/cyberls-google-connect-personal/img-7.png"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(html, tt.text) {
				t.Fatalf("personal connect guide is missing %q", tt.text)
			}
		})
	}
}

func TestGoogleWorkspaceConnectGuideKeepsCorporateFlow(t *testing.T) {
	html := string(cyberlsGoogleConnectGuide)
	tests := []struct {
		name string
		text string
	}{
		{name: "workspace title", text: "How to Connect Google Workspace Account in CyberLs"},
		{name: "corporate section", text: "Add Corporate Account"},
		{name: "mailbox selection", text: "Select the mails you want to start backing up for."},
		{name: "dwd reminder", text: "Domain wide delegation"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(html, tt.text) {
				t.Fatalf("workspace connect guide is missing %q", tt.text)
			}
		})
	}
}

func TestGoogleShareAccessGuideIncludesDocSteps(t *testing.T) {
	html := string(cyberlsGoogleShareAccessGuide)
	tests := []struct {
		name string
		text string
	}{
		{name: "title", text: "Share Access"},
		{name: "login url", text: "Login to the CyberLs Using the URL"},
		{name: "connect google", text: "Click on Connect with google Button."},
		{name: "dashboard confirm", text: "The Dashboard View will confirm you have Logged in to the CyberLS."},
		{name: "users and groups", text: "Now click on the User and group."},
		{name: "invite popup", text: "Click on the Invite button this raises a pop-up"},
		{name: "send invite", text: "Now Click on the send Invite Button after the Services services selection is done."},
		{name: "screenshot 1", text: "/static/resources/cyberls-google-share-access/img-1.png"},
		{name: "screenshot 2", text: "/static/resources/cyberls-google-share-access/img-2.png"},
		{name: "screenshot 3", text: "/static/resources/cyberls-google-share-access/img-3.png"},
		{name: "screenshot 4", text: "/static/resources/cyberls-google-share-access/img-4.png"},
		{name: "screenshot 5", text: "/static/resources/cyberls-google-share-access/img-5.png"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(html, tt.text) {
				t.Fatalf("share access guide is missing %q", tt.text)
			}
		})
	}
}

func TestGoogleRestoreGuideIncludesDocRestoreFlows(t *testing.T) {
	html := string(cyberlsGoogleRestoreGuide)
	tests := []struct {
		name string
		text string
	}{
		{name: "corporate gmail", text: "Corporate Admin flow to restore the data in Gmail"},
		{name: "corporate drive", text: "Corporate Admin Flow to restore the data in the Drive"},
		{name: "corporate contacts", text: "Corporate Admin Flow to restore the data in the Contacts."},
		{name: "corporate calendar", text: "Corporate Admin flow to restore the data in the Calender."},
		{name: "personal gmail", text: "Restoration of the Gmail Data in the Personal account."},
		{name: "personal drive", text: "Restoration of the Google Drive Data in the Personal account."},
		{name: "personal contacts", text: "Restoration of the Google Contact Data in the Personal account."},
		{name: "personal calendar", text: "Restoration of the Google Calendar Data in the Personal account."},
		{name: "gmail insert scope", text: "https://www.googleapis.com/auth/gmail.insert"},
		{name: "drive file scope", text: "https://www.googleapis.com/auth/drive.file"},
		{name: "contacts scope", text: "https://www.googleapis.com/auth/contacts"},
		{name: "calendar events scope", text: "https://www.googleapis.com/auth/calendar.events"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(html, tt.text) {
				t.Fatalf("restore guide is missing %q", tt.text)
			}
		})
	}
}
