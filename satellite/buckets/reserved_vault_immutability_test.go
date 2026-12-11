// Copyright (C) 2026 StorX Labs, Inc.
// See LICENSE for copying information.

package buckets_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/StorXNetwork/StorXMonitor/satellite/buckets"
	"github.com/StorXNetwork/common/uuid"
)

type fakeVersioningDB struct {
	state       map[string]buckets.Versioning
	enableCalls map[string]int
	failEnable  bool
}

func newFakeVersioningDB(initial map[string]buckets.Versioning) *fakeVersioningDB {
	cp := make(map[string]buckets.Versioning, len(initial))
	for k, v := range initial {
		cp[k] = v
	}
	return &fakeVersioningDB{state: cp, enableCalls: map[string]int{}}
}

func (f *fakeVersioningDB) GetBucketVersioningState(_ context.Context, bucketName []byte, _ uuid.UUID) (buckets.Versioning, error) {
	v, ok := f.state[string(bucketName)]
	if !ok {
		return buckets.VersioningUnsupported, buckets.ErrBucketNotFound.New("%s", string(bucketName))
	}
	return v, nil
}

func (f *fakeVersioningDB) EnableBucketVersioning(_ context.Context, bucketName []byte, _ uuid.UUID) error {
	f.enableCalls[string(bucketName)]++
	if f.failEnable {
		return nil // simulate silent non-transition so verification catches it
	}
	f.state[string(bucketName)] = buckets.VersioningEnabled
	return nil
}

func TestDefaultImmutabilityRulesForReservedVaults_Permanent(t *testing.T) {
	t.Parallel()

	reserved := []string{
		"cyberls-gmail", "gmail", "cyberls-drive", "google-drive", "google-cloud",
		"google-photos", "cyberls-photos", "google-calendar", "google-contacts",
		"cyberls-calendar", "cyberls-contacts",
		"outlook", "outlook-calendar", "outlook-contacts", "outlook-onedrive",
		"OUTLOOK-ONEDRIVE", "outlook-sharepoint", "outlook-teams", "outlook-groups",
	}
	for _, name := range reserved {
		t.Run(name, func(t *testing.T) {
			require.True(t, buckets.IsGoogleOrMicrosoftReservedVault(name))
			require.True(t, buckets.RequiresDefaultVersioning(name))
			rules := buckets.DefaultImmutabilityRulesForBucket(name)
			require.True(t, rules.Immutability)
			require.Equal(t, buckets.PermanentRetentionPeriod, rules.RetentionPeriod)
			require.True(t, rules.IsPermanent())
			created := time.Now().AddDate(-10, 0, 0)
			require.True(t, rules.BlocksDelete(created, time.Now()))
			require.Contains(t, rules.DeleteDeniedMessage("object", created), "permanently immutable")
		})
	}

	for _, name := range []string{"my-custom-bucket", "dropbox"} {
		t.Run(name, func(t *testing.T) {
			require.False(t, buckets.IsGoogleOrMicrosoftReservedVault(name))
			require.False(t, buckets.RequiresDefaultVersioning(name))
			rules := buckets.DefaultImmutabilityRulesForBucket(name)
			require.False(t, rules.Immutability)
			require.False(t, rules.IsPermanent())
			require.False(t, rules.BlocksDelete(time.Now(), time.Now()))
		})
	}
}

func TestEnsureReservedVaultVersioning(t *testing.T) {
	t.Parallel()

	pid := uuid.UUID{1}

	cases := []struct {
		name        string
		bucket      string
		initial     buckets.Versioning
		wantChanged bool
		wantFinal   buckets.Versioning
		wantCalls   int
	}{
		{
			name:        "unversioned reserved vault migrates to enabled",
			bucket:      "outlook-onedrive",
			initial:     buckets.Unversioned,
			wantChanged: true,
			wantFinal:   buckets.VersioningEnabled,
			wantCalls:   1,
		},
		{
			name:        "legacy unsupported reserved vault migrates to enabled",
			bucket:      "cyberls-drive",
			initial:     buckets.VersioningUnsupported,
			wantChanged: true,
			wantFinal:   buckets.VersioningEnabled,
			wantCalls:   1,
		},
		{
			name:        "suspended reserved vault re-enables versioning",
			bucket:      "google-drive",
			initial:     buckets.VersioningSuspended,
			wantChanged: true,
			wantFinal:   buckets.VersioningEnabled,
			wantCalls:   1,
		},
		{
			name:        "already versioned reserved vault is idempotent no-op",
			bucket:      "outlook",
			initial:     buckets.VersioningEnabled,
			wantChanged: false,
			wantFinal:   buckets.VersioningEnabled,
			wantCalls:   0,
		},
		{
			name:        "non-reserved bucket is never modified",
			bucket:      "my-custom-bucket",
			initial:     buckets.Unversioned,
			wantChanged: false,
			wantFinal:   buckets.Unversioned,
			wantCalls:   0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeVersioningDB(map[string]buckets.Versioning{tc.bucket: tc.initial})
			changed, err := buckets.EnsureReservedVaultVersioning(context.Background(), db, pid, []byte(tc.bucket))
			require.NoError(t, err)
			require.Equal(t, tc.wantChanged, changed)
			require.Equal(t, tc.wantFinal, db.state[tc.bucket])
			require.Equal(t, tc.wantCalls, db.enableCalls[tc.bucket])

			// Second call must always be an idempotent no-op and never disable versioning.
			changed2, err := buckets.EnsureReservedVaultVersioning(context.Background(), db, pid, []byte(tc.bucket))
			require.NoError(t, err)
			require.False(t, changed2)
			require.Equal(t, tc.wantFinal, db.state[tc.bucket])
		})
	}

	t.Run("fails verification if versioning did not stick", func(t *testing.T) {
		db := newFakeVersioningDB(map[string]buckets.Versioning{"outlook-onedrive": buckets.Unversioned})
		db.failEnable = true
		changed, err := buckets.EnsureReservedVaultVersioning(context.Background(), db, pid, []byte("outlook-onedrive"))
		require.Error(t, err)
		require.False(t, changed)
	})
}

func TestImmutabilityRules_StorxwebTimedOldFlow(t *testing.T) {
	t.Parallel()

	// storxweb: immutability + N days — opens after expiry.
	rules := buckets.ImmutabilityRules{Immutability: true, RetentionPeriod: 90}
	require.False(t, rules.IsPermanent())
	created := time.Now().AddDate(0, 0, -91)
	require.False(t, rules.BlocksDelete(created, time.Now()))
	createdRecent := time.Now().AddDate(0, 0, -10)
	require.True(t, rules.BlocksDelete(createdRecent, time.Now()))
}

func TestImmutabilityRules_LegacyZeroPeriodDoesNotBlockTimed(t *testing.T) {
	t.Parallel()

	// Legacy storxweb: immutability on with period 0 → no timed delete block.
	rules := buckets.ImmutabilityRules{Immutability: true, RetentionPeriod: 0}
	require.False(t, rules.IsPermanent())
	require.False(t, rules.BlocksDelete(time.Now().AddDate(-1, 0, 0), time.Now()))
}
