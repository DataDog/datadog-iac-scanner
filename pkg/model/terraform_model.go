/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

// TerraformInstance is a written block label and its count/for_each suffix.
type TerraformInstance struct {
	Label, Suffix string
}

// TerraformInstanceKey names a resource block in the document's kind/type/name
// namespaces. Kind is "resource", "data", or "ephemeral".
type TerraformInstanceKey struct {
	Kind, Type, Name string
}

// TerraformBlock identifies a declared Terraform block.
type TerraformBlock struct {
	Kind, Type, Name string
}

// TerraformOverrideSource maps effective Terraform fields to the files that
// supplied them and identifies the declaration in the document being scanned.
type TerraformOverrideSource struct {
	DeclarationStart ResourceLine
	Fields           map[string]string
}

// TerraformOverrideFinding separates the location explaining a finding from
// that of its declaration, which identifies the affected inventory block.
type TerraformOverrideFinding struct {
	SourceFileID     string
	DeclarationStart ResourceLine
}

// PlanResourceKey is a terraform plan -json resource section and document key.
type PlanResourceKey struct {
	Section, Key string
}

// TerraformScope carries caller-supplied root module and module instance
// context, declared blocks, and plan-native addresses. RootModule is not
// inferred from the directory containing a resource's source file.
type TerraformScope struct {
	RootModule    string
	ModuleAddress string
	Blocks        map[TerraformBlock]bool
	PlanAddresses map[PlanResourceKey]string
}
