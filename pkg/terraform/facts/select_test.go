/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

package facts

import (
	"context"
	"testing"

	"github.com/DataDog/datadog-iac-scanner/pkg/vfs"
)

// TestSelect covers what rule fixtures cannot: they are always locked.
func TestSelect(t *testing.T) {
	const aws, google = registry + "hashicorp/aws", registry + "hashicorp/google"
	required := func(name, constraint string) string {
		return `terraform {
  required_providers {
    ` + name + ` = { source = "hashicorp/` + name + `", version = "` + constraint + `" }
  }
}
`
	}
	lock := func(address, v string) string {
		return `provider "` + address + `" {
  version = "` + v + `"
}
`
	}
	const registryModule = `module "m" {
  source = "terraform-aws-modules/vpc/aws"
}
`
	tests := []struct {
		name    string
		files   map[string]string
		address string
		want    int
	}{
		{"no constraint", map[string]string{"main.tf": `resource "aws_s3_bucket" "b" {}`}, aws, newestMajor(aws)},
		{"no constraint, unreadable module", map[string]string{"main.tf": registryModule}, aws, 0},
		{"local name of another source", map[string]string{"main.tf": `terraform {
  required_providers {
    aws = { source = "acme/aws" }
  }
}
resource "aws_s3_bucket" "b" {}
`}, aws, 0},
		{"named with no version", map[string]string{"main.tf": `terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
`}, aws, newestMajor(aws)},
		{"pessimistic", map[string]string{"main.tf": required("aws", "~> 6.0")}, aws, 6},
		{"admits a newer major", map[string]string{"main.tf": required("google", ">= 5.0")}, google, newestMajor(google)},
		{"admits only newer majors", map[string]string{"main.tf": required("google", ">= 99.0")}, google, 0},
		{"excludes one version", map[string]string{"main.tf": required("google", "!= 6.50.0")}, google, newestMajor(google)},
		{"prerelease", map[string]string{"main.tf": required("aws", "6.0.0-beta1")}, aws, 6},
		{"lock admitted", map[string]string{"main.tf": required("aws", "~> 6"), lockFile: lock(aws, "6.10.0")}, aws, 6},
		{"lock refused", map[string]string{"main.tf": required("aws", "~> 6"), lockFile: lock(aws, "5.100.0")}, aws, 0},
		{"lock unparsable", map[string]string{"main.tf": required("aws", "~> 6"), lockFile: "provider {"}, aws, 0},
		{"unreadable module, one major", map[string]string{"main.tf": required("aws", "~> 6") + registryModule}, aws, 6},
		{"pessimistic major", map[string]string{"main.tf": required("aws", "~> 6")}, aws, 6},
		{"exclusive bounds", map[string]string{"main.tf": required("aws", "> 6.2.0, < 6.5")}, aws, 6},
		{"excluded first release", map[string]string{"main.tf": required("aws", ">= 5.0, < 6.1, != 6.0.0")}, aws, 6},
		{"unreadable module, two majors", map[string]string{"main.tf": required("aws", ">= 5, < 7") + registryModule}, aws, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := map[string][]byte{}
			for name, src := range tt.files {
				files["/root/"+name] = []byte(src)
			}
			if got := Select(context.Background(), vfs.NewMemFS(files), "/root").Major(tt.address); got != tt.want {
				t.Errorf("Major(%s) = %d, want %d", tt.address, got, tt.want)
			}
		})
	}
}

func TestAdmitsMajor(t *testing.T) {
	for _, row := range []struct {
		cs    []string
		major int
		want  bool
	}{
		{nil, 6, true},
		{[]string{"~> 6"}, 6, true},
		{[]string{"~> 4.0"}, 6, false},
		{[]string{">= 5.0"}, 6, true},
		{[]string{"6.75.0"}, 6, true},
		{[]string{"> 6.2.0, < 6.5"}, 6, true},
		{[]string{">= 5.0, < 6.1, != 6.0.0"}, 6, true},
		{[]string{"not a constraint"}, 6, false},
	} {
		if got := AdmitsMajor(row.cs, row.major); got != row.want {
			t.Errorf("AdmitsMajor(%q, %d) = %v, want %v", row.cs, row.major, got, row.want)
		}
	}
}
