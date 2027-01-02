/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Package rego holds the Rego libraries that scoped rules import.
// data.datadog.scoped reads resource values with their unknowns, and
// data.datadog.output builds the parts of a finding and its fixes.
package rego

import _ "embed"

// Scoped is scoped.rego, package datadog.scoped.
//
//go:embed scoped.rego
var Scoped string

// Output is output.rego, package datadog.output.
//
//go:embed output.rego
var Output string
