/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package storage

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
)

// TestMemoryStorage_SaveFile tests the functions [SaveFile()]
func TestMemoryStorage_SaveFile(t *testing.T) {
	type fields struct {
		vulnerabilities []model.Vulnerability
		allFiles        model.FileMetadatas
	}
	type args struct {
		in0      context.Context
		metadata *model.FileMetadata
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		{
			name: "SaveFile",
			fields: fields{
				vulnerabilities: []model.Vulnerability{},
				allFiles:        model.FileMetadatas{},
			},
			args: args{
				in0: nil,
				metadata: &model.FileMetadata{
					ID:           "id",
					ScanID:       "scan_id",
					OriginalData: "orig_data",
					FilePath:     "file_name",
				},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &MemoryStorage{
				vulnerabilities: tt.fields.vulnerabilities,
				allFiles:        tt.fields.allFiles,
			}
			if err := m.SaveFile(tt.args.in0, tt.args.metadata); (err != nil) != tt.wantErr {
				t.Errorf("MemoryStorage.SaveFile() error = %v, wantErr %v", err, tt.wantErr)
			}
			require.Equal(t, tt.args.metadata, m.allFiles[0])
		})
	}
}

func TestMemoryStorageRejectsDuplicateDocumentID(t *testing.T) {
	ctx := t.Context()
	store := NewMemoryStorage()
	first := &model.FileMetadata{ID: "reused", FilePath: "a.yaml"}
	second := &model.FileMetadata{ID: "reused", FilePath: "b.yaml"}
	require.NoError(t, store.SaveFile(ctx, first))
	require.ErrorContains(t, store.SaveFile(ctx, second), "duplicate document ID")
	require.Equal(t, 1, store.DuplicateDocumentIDs())
	files, err := store.GetFiles(ctx, "")
	require.NoError(t, err)
	require.Equal(t, model.FileMetadatas{first}, files)
}

// TestMemoryStorage tests the functions GetFiles and GetVulnerabilities.
func TestMemoryStorage(t *testing.T) { //nolint
	type fields struct {
		vulnerabilities []model.Vulnerability
		allFiles        model.FileMetadatas
	}
	type args struct {
		in0 context.Context
		in1 string
		in2 []string
	}
	type want struct {
		metadata        model.FileMetadatas
		vulnerabilities []model.Vulnerability
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		want    want
		wantErr bool
	}{
		{
			name: "test_case",
			fields: fields{
				vulnerabilities: []model.Vulnerability{
					{
						ID:        0,
						ScanID:    "scan_id",
						FileID:    "file_id",
						FileName:  "file_name",
						QueryID:   "query_id",
						QueryName: "query_name",
						Line:      1,
						SearchKey: "search_key",
					},
				},
				allFiles: model.FileMetadatas{
					&model.FileMetadata{
						ID:           "id",
						ScanID:       "scan_id",
						OriginalData: "orig_data",
						FilePath:     "file_name",
					},
				},
			},
			args: args{
				in0: nil,
				in1: "",
				in2: []string{},
			},
			wantErr: false,
			want: want{
				metadata: model.FileMetadatas{
					&model.FileMetadata{
						ID:           "id",
						ScanID:       "scan_id",
						OriginalData: "orig_data",
						FilePath:     "file_name",
					},
				},
				vulnerabilities: []model.Vulnerability{
					{
						ID:        0,
						ScanID:    "scan_id",
						FileID:    "file_id",
						FileName:  "file_name",
						QueryID:   "query_id",
						QueryName: "query_name",
						Line:      1,
						SearchKey: "search_key",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		m := &MemoryStorage{
			vulnerabilities: tt.fields.vulnerabilities,
			allFiles:        tt.fields.allFiles,
		}
		t.Run(fmt.Sprintf("%s", tt.name+"_GetFiles"), func(t *testing.T) {
			got, err := m.GetFiles(tt.args.in0, tt.args.in1)
			if (err != nil) != tt.wantErr {
				t.Errorf("MemoryStorage.GetFiles() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want.metadata) {
				t.Errorf("MemoryStorage.GetFiles() = %v, want %v", got, tt.want)
			}
		})
		t.Run(fmt.Sprintf("%s", tt.name+"_GetVulnerabilities"), func(t *testing.T) {
			got, err := m.GetVulnerabilities(tt.args.in0, tt.args.in1)
			if (err != nil) != tt.wantErr {
				t.Errorf("MemoryStorage.GetVulnerabilities() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want.vulnerabilities) {
				t.Errorf("MemoryStorage.GetVulnerabilities() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMemoryStorage_SaveVulnerabilities tests the functions [SaveVulnerabilities()]
func TestMemoryStorage_SaveVulnerabilities(t *testing.T) {
	type fields struct {
		vulnerabilities []model.Vulnerability
		allFiles        model.FileMetadatas
	}
	type args struct {
		in0             context.Context
		vulnerabilities []model.Vulnerability
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		wantErr bool
	}{
		{
			name: "SaveVulnerabilities",
			fields: fields{
				vulnerabilities: []model.Vulnerability{},
				allFiles:        model.FileMetadatas{},
			},
			args: args{
				in0: nil,
				vulnerabilities: []model.Vulnerability{
					{
						ID:        0,
						ScanID:    "scan_id",
						FileID:    "file_id",
						FileName:  "file_name",
						QueryID:   "query_id",
						QueryName: "query_name",
						Line:      1,
						SearchKey: "search_key",
					},
				},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &MemoryStorage{
				vulnerabilities: tt.fields.vulnerabilities,
				allFiles:        tt.fields.allFiles,
			}
			if err := m.SaveVulnerabilities(tt.args.in0, tt.args.vulnerabilities); (err != nil) != tt.wantErr {
				t.Errorf("MemoryStorage.SaveVulnerabilities() error = %v, wantErr %v", err, tt.wantErr)
			}
			require.Equal(t, tt.args.vulnerabilities, m.vulnerabilities)
		})
	}
}

// Findings of different files of packaged dependencies are all reported at one
// declaration line; they stay distinct by where they were detected.
func TestMemoryStorage_ReportedFindingsAreNotMerged(t *testing.T) {
	declaration := &model.ReportedLocation{Path: "app/Chart.yaml", Line: 5, LineText: "- name: pkg"}
	storage := NewMemoryStorage()
	var saved []model.Vulnerability
	for _, detected := range []string{"app/charts/a/templates/pod.yaml", "app/charts/b/templates/pod.yaml"} {
		v := model.Vulnerability{
			FileName: detected, QueryID: "q", Platform: "Kubernetes", ResourceType: "Pod",
			ResourceName: "release", LineWithVulnerability: "privileged: true",
		}
		declaration.Apply(&v)
		saved = append(saved, v)
	}
	require.NoError(t, storage.SaveVulnerabilities(context.Background(), saved))
	got, err := storage.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, got, 2)

	require.NoError(t, storage.SaveVulnerabilities(context.Background(), saved[:1]))
	got, err = storage.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, got, 2, "the same finding saved twice is still one")
}

// Storage keeps the first finding of each identity in model.CompareFindings
// order, whether or not the findings were already deduplicated.
func TestMemoryStorage_ReportsTheFirstFindingOfEachIdentity(t *testing.T) {
	finding := func(name, searchKey string) model.Vulnerability {
		return model.Vulnerability{
			FileName: "modules/app/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: name, SearchKey: searchKey,
		}
	}
	m := NewMemoryStorage()
	require.NoError(t, m.SaveVulnerabilities(context.Background(), []model.Vulnerability{
		finding("replica", "first"),
		finding("primary", "only"),
		finding("replica", "last"),
	}))

	got, err := m.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, []model.Vulnerability{finding("replica", "first"), finding("primary", "only")}, got)

	again, err := m.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, got, again, "deduplicating an already unique collection leaves it as it is")
}

// The first SaveVulnerabilities retains the caller's backing array but caps
// capacity so a later append cannot write past the caller's length. In-place
// compaction may reorder the caller's logical contents.
func TestMemoryStorage_FirstBatchDoesNotShareCallerCapacity(t *testing.T) {
	finding := func(name, searchKey string) model.Vulnerability {
		return model.Vulnerability{
			FileName: "modules/app/main.tf", Platform: "Terraform", QueryID: "q",
			ResourceType: "aws_s3_bucket", ResourceName: name, SearchKey: searchKey,
		}
	}
	buf := make([]model.Vulnerability, 8)
	buf[0] = finding("replica", "first")
	buf[1] = finding("replica", "last")
	sentinel := finding("sentinel", "unused")
	buf[2] = sentinel
	caller := buf[:2]

	m := NewMemoryStorage()
	require.NoError(t, m.SaveVulnerabilities(context.Background(), caller))

	got, err := m.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, []model.Vulnerability{finding("replica", "first")}, got)
	require.Equal(t, got, caller[:len(got)], "in-place compaction mutates the caller's logical contents")

	require.NoError(t, m.SaveVulnerabilities(context.Background(), []model.Vulnerability{
		finding("other", "batch"),
	}))
	require.Equal(t, sentinel, buf[2], "a later append must not write into the caller's spare capacity")

	got, err = m.GetVulnerabilities(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, []model.Vulnerability{finding("other", "batch"), finding("replica", "first")}, got)
}

// TestMemoryStorage_GetVulnerabilities_MergesHCLAndTFPlanFindings verifies that an HCL-sourced
// and a TFPlan-sourced finding for the same resource (same fingerprint inputs, different FileID
// and Value, since TFPlan-to-HCL mapping resolves both to the same FileName/line) collapse into
// one finding reported as the HCL finding, regardless of which was saved
// first, and that the surviving record is retagged TerraformSourceTFPlanHCL to mark the merge.
func TestMemoryStorage_GetVulnerabilities_MergesHCLAndTFPlanFindings(t *testing.T) {
	hclValue := "static-hcl-value"
	tfplanValue := "computed-plan-value"
	hclFinding := model.Vulnerability{
		FileID:          "hcl-file-id",
		FileName:        "main.tf",
		Platform:        "terraform",
		ResourceType:    "aws_instance",
		ResourceName:    "web",
		QueryID:         "query_id",
		Value:           &hclValue,
		TerraformSource: model.TerraformSourceHCL,
	}
	tfplanFinding := model.Vulnerability{
		FileID:          "tfplan-file-id",
		FileName:        "main.tf",
		Platform:        "terraform",
		ResourceType:    "aws_instance",
		ResourceName:    "web",
		QueryID:         "query_id",
		Value:           &tfplanValue,
		TerraformSource: model.TerraformSourceTFPlan,
	}
	wantMerged := hclFinding
	wantMerged.TerraformSource = model.TerraformSourceTFPlanHCL

	t.Run("HCL saved first", func(t *testing.T) {
		m := &MemoryStorage{vulnerabilities: []model.Vulnerability{hclFinding, tfplanFinding}}
		got, err := m.GetVulnerabilities(context.Background(), "")
		require.NoError(t, err)
		require.Len(t, got, 1, "expected the two findings to merge into one")
		require.Equal(t, wantMerged, got[0], "expected the HCL-located finding to survive, retagged TFPLAN_HCL")
	})

	t.Run("TFPlan saved first", func(t *testing.T) {
		m := &MemoryStorage{vulnerabilities: []model.Vulnerability{tfplanFinding, hclFinding}}
		got, err := m.GetVulnerabilities(context.Background(), "")
		require.NoError(t, err)
		require.Len(t, got, 1, "expected the two findings to merge into one")
		require.Equal(t, wantMerged, got[0], "expected the same merge regardless of save order")
	})
}

// TestNewMemoryStorage tests the functions [NewMemoryStorage()]
func TestNewMemoryStorage(t *testing.T) {
	tests := []struct {
		name string
		want *MemoryStorage
	}{
		{
			name: "new_memory_storage",
			want: &MemoryStorage{
				allFiles:        make(model.FileMetadatas, 0),
				vulnerabilities: make([]model.Vulnerability, 0),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewMemoryStorage(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewMemoryStorage() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestMemoryStorage_GetVulnerabilities_MergesChangeAction verifies that a merged finding carries the
// plan's action, and that collapsing plan findings of several instances keeps the action that
// matters most, whatever the order they are saved in, importing when any of them is.
func TestMemoryStorage_GetVulnerabilities_MergesChangeAction(t *testing.T) {
	finding := func(source, action string, importing bool) model.Vulnerability {
		return model.Vulnerability{
			FileName: "main.tf", Platform: "Terraform", ResourceType: "aws_instance", ResourceName: "web",
			QueryID: "q", TerraformSource: source, ChangeAction: action, ChangeImporting: importing,
		}
	}
	saved := []model.Vulnerability{
		finding(model.TerraformSourceHCL, "", false),
		finding(model.TerraformSourceTFPlan, "no_op", true),
		finding(model.TerraformSourceTFPlan, "update", false),
	}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}} {
		m := &MemoryStorage{}
		for _, i := range order {
			m.vulnerabilities = append(m.vulnerabilities, saved[i])
		}
		got, err := m.GetVulnerabilities(context.Background(), "")
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Equal(t, model.TerraformSourceTFPlanHCL, got[0].TerraformSource)
		require.Equal(t, "update", got[0].ChangeAction)
		require.True(t, got[0].ChangeImporting)
	}
}
