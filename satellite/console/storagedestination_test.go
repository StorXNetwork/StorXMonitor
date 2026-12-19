// Copyright (C) 2026 StorX Network, Inc.
// See LICENSE for copying information.

package console_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/StorXNetwork/StorXMonitor/satellite/console"
)

func TestNormalizeStorageDestinationMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "empty defaults", in: "", want: console.StorageDestinationDefault},
		{name: "default", in: "default", want: console.StorageDestinationDefault},
		{name: "own_nodes", in: "own_nodes", want: console.StorageDestinationOwnNodes},
		{name: "external_s3 normalized", in: "external_s3", want: console.StorageDestinationExternalS3},
		{name: "unknown rejected", in: "s3", wantErr: true},
		{name: "google leftover rejected", in: "cyberls", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := console.NormalizeStorageDestinationMode(tt.in)
			if tt.wantErr {
				require.Error(t, err)
				require.True(t, console.ErrStorageDestinationInvalid.Has(err))
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestExternalS3RejectedOnStorageDestinationMessage_MentionsOutlookNotGoogle(t *testing.T) {
	t.Parallel()

	// DEF-06: wrong endpoint must steer MS BYOS to /external-s3 + outlook-* buckets,
	// never instruct cyberls-gmail / cyberls-drive.
	msg := console.ExternalS3UseDedicatedEndpointMsg
	require.Contains(t, msg, "outlook")
	require.Contains(t, msg, "outlook-onedrive")
	require.Contains(t, msg, "/external-s3")
	require.NotContains(t, msg, "cyberls-gmail")
	require.NotContains(t, msg, "cyberls-drive")
	// SharePoint/Teams workloads are UI-hidden; do not require those buckets for BYOS.
	require.NotContains(t, msg, "outlook-sharepoint")
	require.NotContains(t, msg, "outlook-teams")
}
