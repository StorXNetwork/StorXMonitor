// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package console

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUpdateGoogleBackupAutoSyncJobsByProjectRequest_Validate(t *testing.T) {
	tests := []struct {
		name    string
		req     UpdateGoogleBackupAutoSyncJobsByProjectRequest
		wantErr string
	}{
		{
			name: "valid minimal identifiers with update field",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				ProjectID:   "00000000-0000-0000-0000-000000000001",
				GoogleEmail: "user@gmail.com",
				Active:      boolPtr(true),
			},
		},
		{
			name: "missing project_id",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				GoogleEmail: "user@gmail.com",
				Active:      boolPtr(true),
			},
			wantErr: "project_id is required",
		},
		{
			name: "missing google_email",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				ProjectID: "00000000-0000-0000-0000-000000000001",
				Active:    boolPtr(true),
			},
			wantErr: "google_email is required",
		},
		{
			name: "no update fields",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				ProjectID:   "00000000-0000-0000-0000-000000000001",
				GoogleEmail: "user@gmail.com",
			},
			wantErr: "at least one update field is required",
		},
		{
			name: "code counts as update field",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				ProjectID:   "00000000-0000-0000-0000-000000000001",
				GoogleEmail: "user@gmail.com",
				Code:        "oauth-code",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestUpdateGoogleBackupAutoSyncJobsByProjectRequest_backupToolsPayload(t *testing.T) {
	tests := []struct {
		name    string
		req     UpdateGoogleBackupAutoSyncJobsByProjectRequest
		want    map[string]interface{}
		wantErr string
	}{
		{
			name: "omits code and sends refresh_token",
			req: UpdateGoogleBackupAutoSyncJobsByProjectRequest{
				ProjectID:    "proj-1",
				GoogleEmail:  "user@gmail.com",
				RefreshToken: "rt-1",
				Active:       boolPtr(false),
			},
			want: map[string]interface{}{
				"project_id":    "proj-1",
				"google_email":  "user@gmail.com",
				"refresh_token": "rt-1",
				"active":        false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := tt.req.backupToolsPayload()
			if tt.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)

			var got map[string]interface{}
			require.NoError(t, json.Unmarshal(body, &got))
			require.Equal(t, tt.want, got)
			_, hasCode := got["code"]
			require.False(t, hasCode)
		})
	}
}

func TestUpdateGoogleBackupAutoSyncJobRequest_Validate(t *testing.T) {
	tests := []struct {
		name    string
		req     UpdateGoogleBackupAutoSyncJobRequest
		wantErr string
	}{
		{
			name: "active only",
			req:  UpdateGoogleBackupAutoSyncJobRequest{Active: boolPtr(true)},
		},
		{
			name:    "missing active",
			req:     UpdateGoogleBackupAutoSyncJobRequest{},
			wantErr: "active is required",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.req.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestUpdateGoogleBackupAutoSyncJobRequest_backupToolsPayload(t *testing.T) {
	body, err := UpdateGoogleBackupAutoSyncJobRequest{Active: boolPtr(true)}.backupToolsPayload()
	require.NoError(t, err)

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal(body, &got))
	require.Equal(t, map[string]interface{}{"active": true}, got)
}

func TestNormalizeEmailOrgUnits(t *testing.T) {
	emails := []string{"billing@salestalker.com", "support@salestalker.com"}
	got := normalizeEmailOrgUnits(map[string]string{
		"Billing@salestalker.com": "/",
		"support@salestalker.com": " /SAles ",
		"other@salestalker.com":   "/Skip",
		"":                        "/",
		"x@y.com":                 "",
	}, emails)
	require.Equal(t, map[string]string{
		"billing@salestalker.com": "/",
		"support@salestalker.com": "/SAles",
	}, got)
	require.Nil(t, normalizeEmailOrgUnits(nil, emails))
	require.Nil(t, normalizeEmailOrgUnits(map[string]string{"a@b.com": "/"}, nil))
}

func TestOrgUnitPathMapFromDomainUsers(t *testing.T) {
	src := GmailCorporateDomainUsersResponse{
		"organizational_units": []interface{}{
			map[string]interface{}{
				"org_unit_path": "/",
				"users": []interface{}{
					map[string]interface{}{"email": "billing@salestalker.com"},
				},
			},
			map[string]interface{}{
				"org_unit_path": "/SAles",
				"users": []interface{}{
					map[string]interface{}{"email": "Support@salestalker.com", "org_unit_path": "/SAles"},
					map[string]interface{}{"email": "sales@salestalker.com"},
				},
			},
		},
	}
	require.Equal(t, map[string]string{
		"billing@salestalker.com": "/",
		"support@salestalker.com": "/SAles",
		"sales@salestalker.com":   "/SAles",
	}, orgUnitPathMapFromDomainUsers(src))
}

func TestShouldEnrichJobOrgUnits(t *testing.T) {
	emails := []string{"billing@salestalker.com", "support@salestalker.com"}
	require.False(t, shouldEnrichJobOrgUnits("personal", emails, nil))
	require.True(t, shouldEnrichJobOrgUnits("admin_workspace", emails, nil))
	require.True(t, shouldEnrichJobOrgUnits("admin_workspace", emails, map[string]string{"billing@salestalker.com": "/"}))
	require.False(t, shouldEnrichJobOrgUnits("admin_workspace", emails, map[string]string{
		"billing@salestalker.com": "/",
		"support@salestalker.com": "/SAles",
	}))
}

func TestNeedsScheduleInBody(t *testing.T) {
	require.True(t, CreateGoogleBackupAutoSyncJobsRequest{Interval: "3h"}.needsScheduleInBody())
	require.False(t, CreateGoogleBackupAutoSyncJobsRequest{PolicyID: intPtr(50), Interval: "3h"}.needsScheduleInBody())
	require.False(t, CreateGoogleBackupAutoSyncJobsRequest{PolicyScope: "org_unit", Interval: "3h"}.needsScheduleInBody())
}

func TestAllowsEmptyTopLevelServices(t *testing.T) {
	require.False(t, CreateGoogleBackupAutoSyncJobsRequest{}.allowsEmptyTopLevelServices())
	require.False(t, CreateGoogleBackupAutoSyncJobsRequest{
		PolicyScope: "org_unit",
		OrgUnitSchedules: map[string]GoogleBackupOrgUnitSchedule{
			"/":      {Interval: "3h", Services: []string{"gmail"}},
			"/SAles": {Interval: "daily"},
		},
	}.allowsEmptyTopLevelServices())
	require.True(t, CreateGoogleBackupAutoSyncJobsRequest{
		PolicyScope: "org_unit",
		OrgUnitSchedules: map[string]GoogleBackupOrgUnitSchedule{
			"/":      {Interval: "3h", Services: []string{"gmail"}},
			"/SAles": {Interval: "daily", Services: []string{"gmail", "drive"}},
		},
	}.allowsEmptyTopLevelServices())
}

func TestNormalizeOrgUnitSchedules(t *testing.T) {
	got, err := normalizeOrgUnitSchedules(map[string]GoogleBackupOrgUnitSchedule{
		"/":       {Interval: " 3h ", On: "", PolicyName: " Root ", Services: []string{" Gmail ", "drive"}},
		" /SAles": {Interval: "daily", On: "12am", PolicyName: "SAles", Services: []string{"calendar"}},
		"  ":      {Interval: "weekly"},
	})
	require.NoError(t, err)
	require.Equal(t, map[string]GoogleBackupOrgUnitSchedule{
		"/":      {Interval: "3h", PolicyName: "Root", Services: []string{"gmail", "drive"}},
		"/SAles": {Interval: "daily", On: "12am", PolicyName: "SAles", Services: []string{"calendar"}},
	}, got)
	empty, err := normalizeOrgUnitSchedules(nil)
	require.NoError(t, err)
	require.Nil(t, empty)
}

func TestNormalizeGoogleBackupServicesAllowEmpty(t *testing.T) {
	got, err := normalizeGoogleBackupServices(nil, true)
	require.NoError(t, err)
	require.Nil(t, got)
	_, err = normalizeGoogleBackupServices(nil, false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "at least one service is required")
}

func TestCollectGoogleBackupServices(t *testing.T) {
	got := collectGoogleBackupServices([]string{"gmail"}, map[string]GoogleBackupOrgUnitSchedule{
		"/":      {Services: []string{"gmail", "drive"}},
		"/SAles": {Services: []string{"calendar"}},
	})
	require.ElementsMatch(t, []string{"gmail", "drive", "calendar"}, got)
}

func TestGoogleBackupGmailEmails_AllowsNonGmailServices(t *testing.T) {
	personal := &GoogleBackupCredential{Email: "user@gmail.com", AccountType: "personal"}
	corp := &GoogleBackupCredential{Email: "admin@acme.com", AccountType: "admin_workspace"}

	// Drive-only personal account with explicit email is allowed (no longer blocked for lacking gmail).
	got, err := googleBackupGmailEmails([]string{"drive"}, []string{"user@gmail.com"}, personal)
	require.NoError(t, err)
	require.Equal(t, []string{"user@gmail.com"}, got)

	// Drive-only personal account with omitted email falls back to credential email.
	got, err = googleBackupGmailEmails([]string{"drive"}, nil, personal)
	require.NoError(t, err)
	require.Equal(t, []string{"user@gmail.com"}, got)

	// Corporate calendar-only requires at least one employee email.
	_, err = googleBackupGmailEmails([]string{"calendar"}, nil, corp)
	require.Error(t, err)

	got, err = googleBackupGmailEmails([]string{"calendar"}, []string{"emp@acme.com"}, corp)
	require.NoError(t, err)
	require.Equal(t, []string{"emp@acme.com"}, got)

	// No services selected rejects non-empty emails.
	_, err = googleBackupGmailEmails(nil, []string{"emp@acme.com"}, corp)
	require.Error(t, err)
}

func intPtr(v int) *int { return &v }

func boolPtr(v bool) *bool { return &v }
