// Copyright (C) 2026 StorX Labs, Inc.
// See LICENSE for copying information.

package buckets_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/StorXNetwork/StorXMonitor/satellite/buckets"
)

func TestDefaultImmutabilityRulesForReservedVaults_Permanent(t *testing.T) {
	t.Parallel()

	reserved := []string{
		"cyberls-gmail", "gmail", "cyberls-drive", "google-drive", "google-photos",
		"google-calendar", "google-contacts", "cyberls-calendar", "cyberls-contacts",
		"outlook", "outlook-calendar", "outlook-contacts", "outlook-onedrive",
		"OUTLOOK-ONEDRIVE", "outlook-sharepoint", "outlook-teams",
	}
	for _, name := range reserved {
		t.Run(name, func(t *testing.T) {
			require.True(t, buckets.IsGoogleOrMicrosoftReservedVault(name))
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
			rules := buckets.DefaultImmutabilityRulesForBucket(name)
			require.False(t, rules.Immutability)
			require.False(t, rules.IsPermanent())
			require.False(t, rules.BlocksDelete(time.Now(), time.Now()))
		})
	}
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
