/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import "strings"

type SCIInfo struct {
	DiffAware            DiffAware
	RepositoryDir        string
	RepositoryCommitInfo RepositoryCommitInfo `json:"repository_commit_info"`
	OrgId                int64                `json:"org_id"`
	PlanDir              string               `json:"-"` // Repository-relative slash path; see PlanRelativePath.
}

// PlanRelativePath strips the plan directory from a repository-relative slash path inside it.
// Other paths, and every path when the plan directory is unset or the root, come back unchanged.
func (s *SCIInfo) PlanRelativePath(p string) string {
	if s.PlanDir == "" || s.PlanDir == "." {
		return p
	}
	if rest, ok := strings.CutPrefix(p, s.PlanDir+"/"); ok && rest != "" {
		return rest
	}
	return p
}

// DiffAware contains the necessary information to be able to perform a diff between two reports
type DiffAware struct {
	Enabled      bool   `json:"enabled"`
	ConfigDigest string `json:"config_digest"`
	BaseSha      string `json:"base_sha"`
	Files        string `json:"files"`
}

type RepositoryCommitInfo struct {
	RepositoryUrl string `json:"repository_url,omitempty"`
	Branch        string `json:"branch,omitempty"`
	CommitSHA     string `json:"sha,omitempty"`
}
