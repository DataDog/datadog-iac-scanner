#!/bin/sh
# Writes plan.json for every conformance case, and for every fixture of the
# seed results rules of test/e2e, or only for the case directories it is
# given. A case is a directory with a main.tf. Each case runs in a scratch
# copy, so no .terraform directory or state lands in the repository. What it
# writes is not committed (see .gitignore): CI runs it before the tests, and a
# test that reads a plan skips without it, or fails under CI.
#
# TERRAFORM is the pinned binary, of the required_version of
# pkg/terraform/schema/versions.tf, which pins the Terraform of the provider
# schemas too and which CI installs: another version writes other plans, so
# the script stops before it plans with one. TF_PLUGIN_CACHE_DIR must hold the
# providers the cases pin, or init downloads them into it. Terraform does not
# lock that directory, so two runs at once must not share it. A case with
# prior.tf applies that config first, so the plan shows an update, replace or
# delete.
#
# A case with variables.json has variables the scanner does not know: each of
# its runs, the values of the variables for one plan, is planned into
# runs/<n>.plan.json, n from 1, in place of plan.json. A run must plan.
#
# A case of links/ checks that the links the scanner resolves match the
# references of the applied state: terraform test applies it with a mock aws
# provider, once per run of its variables.json or twice when it has none, each
# run with a state of its own so the mock ids differ, and writes the state of
# run n into states/<n>.state.json, shaped as a plan whose planned values are
# the state. A case with apply.tftest.hcl writes its runs itself, to override
# values the mock would draw, such as ids no function changes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tf=${TERRAFORM:-terraform}
versions=$here/../../pkg/terraform/schema/versions.tf
pinned=$(sed -n 's/^ *required_version *= *"\([0-9.]*\)" *$/\1/p' "$versions")
if [ -z "$pinned" ]; then
	echo "generate.sh: pkg/terraform/schema/versions.tf pins no exact required_version" >&2
	exit 1
fi
version=$("$tf" version -json | jq -r .terraform_version)
if [ "$version" != "$pinned" ]; then
	echo "generate.sh: $tf is Terraform $version, not the pinned $pinned (pkg/terraform/schema/versions.tf); set TERRAFORM to a Terraform $pinned binary" >&2
	exit 1
fi
export AWS_REGION=us-east-1 AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test
seeds=$here/../../test/e2e/testdata/scoped_rules
if [ $# -eq 0 ]; then
	set -- "$here"/*/*/ "$seeds"/*/test/*/
fi

# stage copies the case $1 to the new working directory $2 and initializes it.
stage() {
	mkdir -p "$2"
	cp -R "$1/." "$2/"
	rm -rf "$2/plan.json" "$2/prior.tf" "$2/runs" "$2/variables.json" "$2/states" "$2/apply.tftest.hcl"
	(cd "$2" && "$tf" init -input=false -no-color >/dev/null)
}

# plan plans the working directory $1, with the variables file $2 if given,
# into the indented plan file $3, each key on a line of its own.
plan() {
	(
		cd "$1"
		rm -f tfplan
		# An errored plan (unknown count) exits 1 but still writes the plan file.
		if ! "$tf" plan -input=false -no-color ${2:+-var-file=$2} -out=tfplan >plan.log 2>&1 && [ ! -f tfplan ]; then
			cat plan.log >&2
			exit 1
		fi
		"$tf" show -json tfplan | jq . >"$3"
	)
}

# apply applies the case $1, staged in $2, in each of its runs.
apply() {
	runs='[{}, {}]'
	[ -f "$1/variables.json" ] && runs=$(jq -c '.runs' "$1/variables.json")
	mkdir -p "$2/tests"
	if [ -f "$1/apply.tftest.hcl" ]; then
		cp "$1/apply.tftest.hcl" "$2/tests/apply.tftest.hcl"
	else
		{
			[ -f "$2/providers.tf" ] && echo 'mock_provider "aws" {}'
			echo "$runs" | jq -r 'to_entries[] | "run \"r\(.key + 1)\" {\n  command   = apply\n  state_key = \"r\(.key + 1)\"\n  variables {\n\(.value | to_entries | map("    \(.key) = \(.value | tojson)") | join("\n"))\n  }\n}"'
		} >"$2/tests/apply.tftest.hcl"
	fi
	(cd "$2" && "$tf" test -no-color -json -verbose >apply.log) || { cat "$2/apply.log" >&2; exit 1; }
	rm -rf "$1/states"
	mkdir "$1/states"
	jq -c 'select(.type == "test_state") | .test_state.root_module' "$2/apply.log" | {
		n=0
		while read -r state; do
			n=$((n + 1))
			echo "$state" | jq '{format_version: "1.2", configuration: {root_module: {}}, planned_values: {root_module: .}}' >"$1/states/$n.state.json"
			echo "wrote ${1#"$here"/}/states/$n.state.json"
		done
	}
}

for case_dir in "$@"; do
	case_dir=$(cd "$case_dir" && pwd)
	[ -f "$case_dir/main.tf" ] || continue
	work=$(mktemp -d)
	stage "$case_dir" "$work/hcl"
	if [ -f "$case_dir/prior.tf" ]; then
		cp "$case_dir/prior.tf" "$work/hcl/main.tf"
		(cd "$work/hcl" && "$tf" apply -auto-approve -input=false -no-color >/dev/null)
		cp "$case_dir/main.tf" "$work/hcl/main.tf"
	fi
	if [ -f "$case_dir/variables.json" ]; then
		rm -rf "$case_dir/runs"
		mkdir "$case_dir/runs"
		runs=$(jq '.runs | length' "$case_dir/variables.json")
		n=0
		while [ "$n" -lt "$runs" ]; do
			jq ".runs[$n]" "$case_dir/variables.json" >"$work/run.tfvars.json"
			n=$((n + 1))
			plan "$work/hcl" "$work/run.tfvars.json" "$case_dir/runs/$n.plan.json"
			if jq -e '.errored' "$case_dir/runs/$n.plan.json" >/dev/null; then
				cat "$work/hcl/plan.log" >&2
				echo "${case_dir#"$here"/}: the plan of run $n errored" >&2
				exit 1
			fi
			echo "wrote ${case_dir#"$here"/}/runs/$n.plan.json"
		done
	else
		plan "$work/hcl" "" "$case_dir/plan.json"
		echo "wrote ${case_dir#"$here"/}/plan.json"
	fi
	case "$case_dir" in
	"$here"/links/*) apply "$case_dir" "$work/hcl" ;;
	esac
	rm -rf "$work"
done
