// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package console_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/StorXNetwork/common/grant"
	"github.com/StorXNetwork/StorXMonitor/satellite/console"
)

// DEF-01: table-driven corner cases for shared-vault expiry filtering and
// permission intersection. Pure helpers — no Satellite / Spanner required.
func TestFilterActiveMemberGrants_CornerCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)
	exactNow := now
	oneNsBefore := now.Add(-time.Nanosecond)
	oneNsAfter := now.Add(time.Nanosecond)

	tests := []struct {
		name       string
		grants     []console.MemberBucketGrant
		wantBuckets []string
	}{
		{
			name:        "empty input",
			grants:      nil,
			wantBuckets: nil,
		},
		{
			name: "nil expiry kept forever",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", Prefix: "a@x.com/", ExpiresAt: nil},
				{Bucket: "outlook", Prefix: "a@x.com/", ExpiresAt: nil},
			},
			wantBuckets: []string{"gmail", "outlook"},
		},
		{
			name: "all expired dropped",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", ExpiresAt: &past},
				{Bucket: "outlook", ExpiresAt: &past},
			},
			wantBuckets: nil,
		},
		{
			name: "exact now treated as expired",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", ExpiresAt: &exactNow},
			},
			wantBuckets: nil,
		},
		{
			name: "one nanosecond before now expired",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", ExpiresAt: &oneNsBefore},
			},
			wantBuckets: nil,
		},
		{
			name: "one nanosecond after now still active",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", ExpiresAt: &oneNsAfter},
			},
			wantBuckets: []string{"gmail"},
		},
		{
			name: "mixed Google and MS — keep only future",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", Prefix: "a@x.com/", ExpiresAt: &past},
				{Bucket: "drive", Prefix: "a@x.com/", ExpiresAt: &future},
				{Bucket: "outlook", Prefix: "a@x.com/", ExpiresAt: &past},
				{Bucket: "outlook-onedrive", Prefix: "a@x.com/", ExpiresAt: nil},
				{Bucket: "outlook-contacts", Prefix: "a@x.com/", ExpiresAt: &future},
			},
			wantBuckets: []string{"drive", "outlook-onedrive", "outlook-contacts"},
		},
		{
			name: "duplicate buckets — drop expired keep active",
			grants: []console.MemberBucketGrant{
				{Bucket: "gmail", Prefix: "a@x.com/", ExpiresAt: &past},
				{Bucket: "gmail", Prefix: "a@x.com/inbox/", ExpiresAt: &future},
			},
			wantBuckets: []string{"gmail"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := console.FilterActiveMemberGrants(tt.grants, now)
			if tt.wantBuckets == nil {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, len(tt.wantBuckets))
			for i, want := range tt.wantBuckets {
				require.Equal(t, want, got[i].Bucket)
			}
		})
	}
}

func TestIntersectPermission_ExpiresAtClamp(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	earlier := now.Add(2 * time.Hour)
	later := now.Add(48 * time.Hour)

	tests := []struct {
		name           string
		requested      *grant.Permission
		acl            console.MemberBucketGrant
		wantList       bool
		wantDownload   bool
		wantNotAfter   time.Time
		wantNotAfterZero bool
	}{
		{
			name: "nil request uses ACL expiry as NotAfter",
			requested: nil,
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: true, ExpiresAt: &earlier,
			},
			wantList: true, wantDownload: true, wantNotAfter: earlier,
		},
		{
			name: "requested NotAfter later than ACL — clamp to ACL",
			requested: &grant.Permission{
				AllowList: true, AllowDownload: true, NotAfter: later,
			},
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: true, ExpiresAt: &earlier,
			},
			wantList: true, wantDownload: true, wantNotAfter: earlier,
		},
		{
			name: "requested NotAfter earlier than ACL — keep request",
			requested: &grant.Permission{
				AllowList: true, AllowDownload: true, NotAfter: earlier,
			},
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: true, ExpiresAt: &later,
			},
			wantList: true, wantDownload: true, wantNotAfter: earlier,
		},
		{
			name: "ACL without expiry leaves request NotAfter",
			requested: &grant.Permission{
				AllowList: true, AllowDownload: true, NotAfter: later,
			},
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: true, ExpiresAt: nil,
			},
			wantList: true, wantDownload: true, wantNotAfter: later,
		},
		{
			name: "ACL without expiry and nil request — zero NotAfter",
			requested: nil,
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: true, ExpiresAt: nil,
			},
			wantList: true, wantDownload: true, wantNotAfterZero: true,
		},
		{
			name: "preview-only ACL still allows download intersection for fetch",
			requested: &grant.Permission{AllowList: true, AllowDownload: true},
			acl: console.MemberBucketGrant{
				AllowList: true, AllowPreview: true, AllowDownload: false, ExpiresAt: &earlier,
			},
			wantList: true, wantDownload: true, wantNotAfter: earlier,
		},
		{
			name: "list-only ACL denies download",
			requested: &grant.Permission{AllowList: true, AllowDownload: true},
			acl: console.MemberBucketGrant{
				AllowList: true, AllowDownload: false, ExpiresAt: &earlier,
			},
			wantList: true, wantDownload: false, wantNotAfter: earlier,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := console.IntersectPermission(tt.requested, tt.acl)
			require.Equal(t, tt.wantList, out.AllowList)
			require.Equal(t, tt.wantDownload, out.AllowDownload)
			require.False(t, out.AllowUpload)
			require.False(t, out.AllowDelete)
			if tt.wantNotAfterZero {
				require.True(t, out.NotAfter.IsZero())
				return
			}
			require.True(t, out.NotAfter.Equal(tt.wantNotAfter), "got %v want %v", out.NotAfter, tt.wantNotAfter)
		})
	}
}

func TestIntersectMemberAccessRequest_WithActiveOnlyACL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(24 * time.Hour)

	// Callers always FilterActiveMemberGrants before Intersect — simulate that.
	rawACL := []console.MemberBucketGrant{
		{Bucket: "gmail", Prefix: "a@x.com/", AllowList: true, AllowDownload: true, ExpiresAt: &past},
		{Bucket: "outlook", Prefix: "a@x.com/", AllowList: true, AllowDownload: true, ExpiresAt: &future},
		{Bucket: "drive", Prefix: "a@x.com/", AllowList: true, AllowDownload: true, ExpiresAt: nil},
	}
	activeACL := console.FilterActiveMemberGrants(rawACL, now)

	tests := []struct {
		name     string
		prefixes []grant.SharePrefix
		wantErr  bool
		wantMsg  string
	}{
		{
			name:     "expired Google gmail denied after filter",
			prefixes: []grant.SharePrefix{{Bucket: "gmail", Prefix: "a@x.com/"}},
			wantErr:  true,
			wantMsg:  "outside member bucket grants",
		},
		{
			name:     "active MS outlook allowed",
			prefixes: []grant.SharePrefix{{Bucket: "outlook", Prefix: "a@x.com/"}},
		},
		{
			name:     "nil-expiry Google drive allowed",
			prefixes: []grant.SharePrefix{{Bucket: "drive", Prefix: "a@x.com/"}},
		},
		{
			name:     "unrestricted empty bucket denied",
			prefixes: []grant.SharePrefix{{Bucket: "", Prefix: ""}},
			wantErr:  true,
			wantMsg:  "all-buckets",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, perm, err := console.IntersectMemberAccessRequest(
				tt.prefixes,
				&grant.Permission{AllowList: true, AllowDownload: true},
				activeACL,
			)
			if tt.wantErr {
				require.Error(t, err)
				require.True(t, console.ErrForbidden.Has(err))
				require.Contains(t, err.Error(), tt.wantMsg)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, perm)
			require.True(t, perm.AllowList)
			require.True(t, perm.AllowDownload)
		})
	}
}
