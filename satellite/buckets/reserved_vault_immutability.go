// Copyright (C) 2026 StorX Labs, Inc.
// See LICENSE for copying information.

package buckets

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/StorXNetwork/common/uuid"
)

// PermanentRetentionPeriod marks ImmutabilityRules that never open (delete
// stays denied). Used only for Google Backup / Microsoft Backup reserved
// vaults created on the CyberLS network. Storxweb (separate console app)
// keeps the existing timed flow: Immutability + RetentionPeriod > 0 days,
// then deletes are allowed after expiry. RetentionPeriod == 0 with
// Immutability follows the legacy storxweb behavior (no timed delete block).
//
// NOTE: Versioning (object version preservation) and ImmutabilityRules
// (delete protection / retention) are independent capabilities. Enabling
// versioning alone does NOT provide WORM immutability.
const PermanentRetentionPeriod = -1

// IsGoogleOrMicrosoftReservedVault reports whether name is a reserved vault
// created by Google Backup or Microsoft Backup (CyberLS network path).
// External S3 (BYOS) does not use this path.
func IsGoogleOrMicrosoftReservedVault(bucketName string) bool {
	switch strings.ToLower(strings.TrimSpace(bucketName)) {
	// Google / CyberLS Backup
	case "cyberls-gmail", "gmail",
		"cyberls-drive", "google-drive", "google-cloud", "google-photos", "cyberls-photos",
		"cyberls-calendar", "google-calendar",
		"cyberls-contacts", "google-contacts":
		return true
	// Microsoft Backup
	case "outlook",
		"outlook-calendar",
		"outlook-contacts",
		"outlook-onedrive",
		"outlook-sharepoint",
		"outlook-teams",
		"outlook-groups":
		return true
	default:
		return false
	}
}

// RequiresDefaultVersioning reports whether a bucket must have S3 object
// versioning enabled by default on create and ensure-bucket.
// Applies only to CyberLS-managed Google/Microsoft reserved vaults — never
// non-reserved buckets (storxweb) and never customer-owned External S3 (BYOS).
func RequiresDefaultVersioning(bucketName string) bool {
	return IsGoogleOrMicrosoftReservedVault(bucketName)
}

// VersioningEnsurer is the minimal DB subset needed to idempotently migrate
// existing reserved vaults to VersioningEnabled.
type VersioningEnsurer interface {
	GetBucketVersioningState(ctx context.Context, bucketName []byte, projectID uuid.UUID) (Versioning, error)
	EnableBucketVersioning(ctx context.Context, bucketName []byte, projectID uuid.UUID) error
}

// EnsureReservedVaultVersioning idempotently ensures an existing Google/MS
// reserved vault has VersioningEnabled:
//  1. Skips non-reserved buckets.
//  2. Checks current versioning state.
//  3. If already VersioningEnabled, returns (false, nil) without touching it.
//  4. Calls EnableBucketVersioning when unversioned/suspended/unsupported.
//  5. Verifies GetBucketVersioningState now reports VersioningEnabled.
//
// Never disables versioning on subsequent calls.
func EnsureReservedVaultVersioning(ctx context.Context, db VersioningEnsurer, projectID uuid.UUID, bucketName []byte) (changed bool, err error) {
	if db == nil || !RequiresDefaultVersioning(string(bucketName)) {
		return false, nil
	}
	state, err := db.GetBucketVersioningState(ctx, bucketName, projectID)
	if err != nil {
		return false, err
	}
	if state == VersioningEnabled {
		return false, nil
	}
	if err := db.EnableBucketVersioning(ctx, bucketName, projectID); err != nil {
		return false, err
	}
	verified, err := db.GetBucketVersioningState(ctx, bucketName, projectID)
	if err != nil {
		return false, err
	}
	if verified != VersioningEnabled {
		return false, ErrBucket.New("reserved vault %q versioning did not transition to enabled (state=%s)", string(bucketName), verified.String())
	}
	return true, nil
}

// DefaultImmutabilityRulesForBucket applies permanent never-open lock only for
// Google/Microsoft reserved vaults on create. Other buckets stay mutable so
// storxweb can set timed ImmutabilityRules via its existing UI/API.
func DefaultImmutabilityRulesForBucket(bucketName string) ImmutabilityRules {
	if IsGoogleOrMicrosoftReservedVault(bucketName) {
		return ImmutabilityRules{
			Immutability:    true,
			RetentionPeriod: PermanentRetentionPeriod, // never opens
		}
	}
	return ImmutabilityRules{
		Immutability:    false,
		RetentionPeriod: 0,
	}
}

// IsPermanent reports never-open lock (MS/Google reserved vaults).
func (r ImmutabilityRules) IsPermanent() bool {
	return r.Immutability && r.RetentionPeriod < 0
}

// BlocksDelete reports whether a delete of an object created at createdAt is denied at now.
// - Permanent (period < 0): always blocked.
// - Timed (period > 0): blocked until createdAt + period days (storxweb old flow).
// - period == 0: no timed block (legacy storxweb).
func (r ImmutabilityRules) BlocksDelete(createdAt, now time.Time) bool {
	if !r.Immutability {
		return false
	}
	if r.RetentionPeriod < 0 {
		return true
	}
	if r.RetentionPeriod == 0 {
		return false
	}
	return now.Before(createdAt.AddDate(0, 0, r.RetentionPeriod))
}

// DeleteDeniedMessage is the PermissionDenied detail when BlocksDelete is true.
func (r ImmutabilityRules) DeleteDeniedMessage(kind string, createdAt time.Time) string {
	if kind == "" {
		kind = "object"
	}
	if r.IsPermanent() {
		return fmt.Sprintf("%s is permanently immutable", kind)
	}
	expiry := createdAt.AddDate(0, 0, r.RetentionPeriod)
	return fmt.Sprintf("%s is immutable until %s", kind, expiry.Format(time.RFC3339))
}
