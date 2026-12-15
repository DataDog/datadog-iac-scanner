#!/bin/sh
# Writes plan.json for every conformance case, and for every fixture of the
# seed results rules of test/e2e, or only for the case directories it is
# given. A case is a directory with a configuration: main.tf, or .tf.json files
# for the cases of JSON configuration. Each case runs in a scratch copy, so no
# .terraform directory or state lands in the repository. What it writes is not
# committed (see .gitignore): CI runs it before the tests, and a test that
# reads a plan skips without it, or fails under CI.
#
# TERRAFORM is the pinned binary, of the required_version of
# pkg/terraform/schema/versions.tf, which pins the Terraform of the provider
# schemas too and which CI installs: another version writes other plans, so
# the script stops before it plans with one. TF_PLUGIN_CACHE_DIR must hold the providers
# the cases pin, or init downloads them into it. Terraform does not lock that
# directory, so two runs at once must not share it. A case with prior.tf
# applies that config first, so the plan shows an update, replace or delete.
# A case with prior.tfstate is planned against that state, unrefreshed, so its
# resources exist with the values the state gives, which no fake credential
# could apply.
#
# A case with a JSON twin of its main.tf (json/main.tf.json, which the
# config package's TestTwinsAreCurrent writes first) has the twin planned too,
# in place of main.tf: its plan must equal the case's, but for the
# configuration, which tells the two syntaxes apart, relevant_attributes,
# whose order Terraform does not keep from one run to the next, and the
# timestamp.
#
# A case with sigma.json is a case of the oracle sigma: its variables are
# unknown to the scanner, and each of its runs, the values of the variables
# for one plan, is planned into sigma/<n>.plan.json, n from 1, in place of
# plan.json. A run must plan: a run whose plan errored, such as one with an
# unknown count, has none of the instances sigma compares, so it fails.
#
# A case of group 13 is a case of the oracle O2 too: terraform test applies it
# with a mock aws provider, once per run of its sigma.json or twice when it
# has none, each run with a state of its own so the mock ids differ, and
# writes the state of run n into o2/<n>.state.json, shaped as a plan whose
# planned values are the state. A case with o2.tftest.hcl writes its runs
# itself, to override values the mock would draw, such as ids no function
# changes.
#
# A case with plan.tfvars.json is planned with it as a variables file, which
# Terraform does not load on its own: the plan has values for its variables
# that no file of its configuration sets, as a plan made with -var has.
#
# A case with broken.tf or broken.tf.json is a case of the oracle O5: a file
# the scanner cannot parse must be one Terraform refuses. It is not planned:
# terraform validate, which reads the configuration before any provider,
# writes validate.json.
#
# A case with refused.tf is a case of O5 too: it omits a field the elements of
# an attribute written as blocks must write, which only its provider's
# validation knows, so terraform validate runs after init and writes
# validate.json. It is not planned either.
#
# A case that uses azurerm, azuread or azapi is planned against azstub
# (cmd/cloudstub -api azure), which stands in for the Azure login and Resource Manager on
# loopback: azurerm and azuread find it by ARM_METADATA_HOSTNAME, azapi by
# ARM_ACTIVE_DIRECTORY_AUTHORITY_HOST and ARM_RESOURCE_MANAGER_ENDPOINT; they
# take its tokens, whose tenant, client and object ids are zero, and read its
# zero subscription. The plan and
# the show of such a case trust the stub's certificate only, by SSL_CERT_FILE,
# and go through a dead proxy, so nothing but loopback is reachable and no
# Azure login is read or needed; init still reaches the registry. The released
# darwin providers ignore SSL_CERT_FILE, so these cases plan on Linux only: on
# macOS each is reported and the script fails once the other cases are planned.
#
# A case that reads data "aws_ami" is planned against ec2stub (cmd/cloudstub
# -api ec2),
# which stands in for the EC2 query API on loopback: the aws provider finds it
# by AWS_ENDPOINT_URL_EC2, and DescribeImages answers one image of the zero
# account, as a lookup that finds none fails the plan. Its plan goes through
# a dead proxy too, so nothing but loopback is reachable.
#
# Plans are indented, so each key is on a line of its own, where the plan
# locator's tests find it.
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
# The github cases configure an empty token, so the provider runs anonymously
# and plans without calling its API. With no token it also asks the GitHub CLI
# for one (`gh auth token`, gh found through GH_PATH, its login under
# GH_CONFIG_DIR): neither the environment's token nor the caller's gh login
# may reach a plan.
unset GITHUB_TOKEN GH_TOKEN GITHUB_ENTERPRISE_TOKEN GH_ENTERPRISE_TOKEN
export GH_PATH=/dev/null GH_CONFIG_DIR=/dev/null
seeds=$here/../../test/e2e/testdata/scoped_rules
if [ $# -eq 0 ]; then
	set -- "$here"/*/*/ "$seeds"/*/test/*/
fi
(cd "$here/../.." && CONFORMANCE_WRITE_TWINS=1 go test ./pkg/terraform/unit/config -run TestTwinsAreCurrent -count=1 >/dev/null)
# azure reports whether the case $1 uses azurerm, azuread or azapi.
azure() {
	grep -qsiE '(hashicorp/(azurerm|azuread)|azure/azapi)|"?(azurerm|azuread|azapi)_|provider "(azurerm|azuread|azapi)"' \
		"$1"/*.tf "$1"/*.tf.json "$1"/json/*.tf.json
}

# launch starts the stub of the API $1 in the directory $2, and waits until it
# listens. cmd/cloudstub is built once.
bin=
launch() {
	if [ -z "$bin" ]; then
		bin=$(mktemp -d)
		(cd "$here/../.." && go build -o "$bin/cloudstub" ./cmd/cloudstub)
	fi
	"$bin/cloudstub" -api "$1" -dir "$2" 2>"$2/stderr" &
	echo $! >"$2/pid"
	n=0
	until [ -f "$2/ready" ]; do
		n=$((n + 1))
		if [ "$n" -gt 100 ] || ! kill -0 "$(cat "$2/pid")" 2>/dev/null; then
			cat "$2/stderr" >&2
			echo "generate.sh: the $1 stub did not start" >&2
			exit 1
		fi
		sleep 0.1
	done
}
# azstub and ec2stub start their stub once.
stub= ec2dir=
azstub() {
	[ -z "$stub" ] || return 0
	stub=$(mktemp -d)
	launch azure "$stub"
}
ec2stub() {
	[ -z "$ec2dir" ] || return 0
	ec2dir=$(mktemp -d)
	launch ec2 "$ec2dir"
}
stop() {
	for d in "$stub" "$ec2dir"; do
		[ -n "$d" ] || continue
		kill "$(cat "$d/pid")" 2>/dev/null || true
		rm -rf "$d"
	done
	[ -z "$bin" ] || rm -rf "$bin"
}
trap stop EXIT
# offline runs Terraform for a case planned against the stub: it trusts only
# the stub's certificate and reaches only loopback, which no proxy serves. The
# providers read what it exports; any other ARM_ or AZURE_ variable is unset,
# so no login of the environment is used. Only these runs see them: other
# providers read ARM_ variables too, as databricks does to log in to Azure.
offline() (
	for v in $(env | sed -nE 's/^((ARM|AZURE)_[A-Za-z0-9_]*)=.*/\1/p'); do
		unset "$v"
	done
	unset NO_PROXY no_proxy
	addr=$(cat "$stub/ready")
	zero=00000000-0000-0000-0000-000000000000
	export SSL_CERT_FILE="$stub/ca.pem" HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 \
		ARM_METADATA_HOSTNAME="$addr" ARM_TENANT_ID=$zero ARM_CLIENT_ID=$zero \
		ARM_SUBSCRIPTION_ID=$zero ARM_CLIENT_SECRET=azstub-placeholder ARM_USE_CLI=false \
		ARM_ACTIVE_DIRECTORY_AUTHORITY_HOST="https://$addr/" ARM_RESOURCE_MANAGER_ENDPOINT="https://$addr/" \
		ARM_DISABLE_INSTANCE_DISCOVERY=true
	exec "$tf" "$@"
)
# ec2 reports whether the case $1 reads data "aws_ami", which the aws provider
# reads from the EC2 API while it plans: in any file of the case, a module or a
# JSON file included, at any indentation. A JSON file that has a data block and
# an aws_ami key counts, which may be a resource: planning that offline too is
# harmless.
ec2() {
	grep -rqsE --include='*.tf' --exclude-dir=.terraform \
		'^[[:space:]]*data[[:space:]]+"?aws_ami"?[[:space:]]' "$1" && return 0
	for f in $(grep -rlsE --include='*.tf.json' --exclude-dir=.terraform '"aws_ami"' "$1"); do
		grep -qs '"data"' "$f" && return 0
	done
	return 1
}

# ec2offline runs Terraform for a case planned against the EC2 stub, which
# alone it reaches.
ec2offline() (
	unset NO_PROXY no_proxy
	export AWS_ENDPOINT_URL_EC2="http://$(cat "$ec2dir/ready")" HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9
	exec "$tf" "$@"
)
# tfrun runs Terraform for the case being planned, offline if it is stubbed:
# each run that starts its providers (plan, show, validate, the apply of
# prior.tf and the terraform test of O2) goes through it, so a stubbed case
# never runs a provider with the login of the environment. init starts none.
tfrun() {
	if [ -n "${stubbed:-}" ]; then
		offline "$@"
	elif [ -n "${ec2stubbed:-}" ]; then
		ec2offline "$@"
	else
		"$tf" "$@"
	fi
}
# unstubbed lists the requests the stub refused, which a case needs it to answer.
unstubbed() {
	jq -r 'select(.status == 404) | "azstub refused \(.method) \(.uri)"' "$stub/requests.jsonl" >&2
}
ec2unstubbed() {
	jq -r 'select(.status != 200) | "ec2stub refused \(.action)"' "$ec2dir/requests.jsonl" >&2
}

# same drops what tells the plan of a twin apart from the plan of its case.
same='del(.timestamp, .configuration, .relevant_attributes)'
# stage copies the case $1 to the new working directory $2 and initializes it.
stage() {
	mkdir -p "$2"
	cp -R "$1/." "$2/"
	rm -rf "$2/plan.json" "$2/prior.tf" "$2/json" "$2/sigma" "$2/sigma.json" "$2/o2" "$2/o2.tftest.hcl" "$2/prior.tfstate"
	(cd "$2" && "$tf" init -input=false -no-color >/dev/null)
}

# show plans the working directory $1, with the variables file $2 if given,
# into $1/show.json.
show() {
	(
		cd "$1"
		rm -f tfplan show.json
		# An errored plan (unknown count) exits 1 but still writes the plan file.
		if ! tfrun plan -input=false -no-color ${refresh:-} ${2:+-var-file=$2} -out=tfplan >plan.log 2>&1; then
			[ -f tfplan ] || {
				cat plan.log >&2
				[ -z "${stubbed:-}" ] || unstubbed
				[ -z "${ec2stubbed:-}" ] || ec2unstubbed
				exit 1
			}
		fi
		tfrun show -json tfplan >show.json
	)
}

# plan plans the case $1 staged in $2, and its twin staged in $3 if any, with
# the variables file $4 if given, into the plan file $5.
plan() {
	show "$2" "${4:-}"
	jq . "$2/show.json" >"$5"
	[ -d "$3" ] || return 0
	show "$3" "${4:-}"
	jq -S "$same" "$5" >"$3/hcl.json"
	jq -S "$same" "$3/show.json" >"$3/twin.json"
	if ! diff "$3/hcl.json" "$3/twin.json" >&2; then
		echo "${1#"$here"/}: the plan of json/main.tf.json differs from the plan of main.tf" >&2
		exit 1
	fi
}

# o2 applies the case $1, staged in $2, in each O2 run.
o2() {
	runs='[{}, {}]'
	[ -f "$1/sigma.json" ] && runs=$(jq -c '.runs' "$1/sigma.json")
	mkdir -p "$2/tests"
	if [ -f "$1/o2.tftest.hcl" ]; then
		cp "$1/o2.tftest.hcl" "$2/tests/o2.tftest.hcl"
	else
		{
			[ -f "$2/providers.tf" ] && echo 'mock_provider "aws" {}'
			echo "$runs" | jq -r 'to_entries[] | "run \"r\(.key + 1)\" {\n  command   = apply\n  state_key = \"r\(.key + 1)\"\n  variables {\n\(.value | to_entries | map("    \(.key) = \(.value | tojson)") | join("\n"))\n  }\n}"'
		} >"$2/tests/o2.tftest.hcl"
	fi
	(cd "$2" && tfrun test -no-color -json -verbose >o2.log) || { cat "$2/o2.log" >&2; exit 1; }
	rm -rf "$1/o2"
	mkdir "$1/o2"
	jq -c 'select(.type == "test_state") | .test_state.root_module' "$2/o2.log" | {
		n=0
		while read -r state; do
			n=$((n + 1))
			echo "$state" | jq '{format_version: "1.2", configuration: {root_module: {}}, planned_values: {root_module: .}}' >"$1/o2/$n.state.json"
			echo "wrote ${1#"$here"/}/o2/$n.state.json"
		done
	}
}

needs_linux=
for case_dir in "$@"; do
	case_dir=$(cd "$case_dir" && pwd)
	[ -n "$(find "$case_dir" -maxdepth 1 \( -name '*.tf' -o -name '*.tf.json' \) -print -quit)" ] || continue
	stubbed= ec2stubbed=
	if ec2 "$case_dir"; then
		ec2stub
		ec2stubbed=1
	fi
	if azure "$case_dir"; then
		if [ "$(uname -s)" = Darwin ]; then
			echo "${case_dir#"$here"/}: not planned: a case of azurerm, azuread or azapi plans against azstub, whose certificate the darwin providers do not trust (they ignore SSL_CERT_FILE); generate it on Linux" >&2
			needs_linux="$needs_linux ${case_dir#"$here"/}"
			continue
		fi
		azstub
		stubbed=1
	fi
	work=$(mktemp -d)
	if [ -f "$case_dir/broken.tf" ] || [ -f "$case_dir/broken.tf.json" ]; then
		cp -R "$case_dir/." "$work/"
		(cd "$work" && tfrun validate -json -no-color >validate.json) || true
		jq . "$work/validate.json" >"$case_dir/validate.json"
		echo "wrote ${case_dir#"$here"/}/validate.json"
		rm -rf "$work"
		continue
	fi
	if [ -f "$case_dir/refused.tf" ]; then
		stage "$case_dir" "$work/hcl"
		(cd "$work/hcl" && tfrun validate -json -no-color >validate.json) || true
		jq . "$work/hcl/validate.json" >"$case_dir/validate.json"
		echo "wrote ${case_dir#"$here"/}/validate.json"
		rm -rf "$work"
		continue
	fi
	stage "$case_dir" "$work/hcl"
	refresh=
	if [ -f "$case_dir/prior.tfstate" ]; then
		cp "$case_dir/prior.tfstate" "$work/hcl/terraform.tfstate"
		refresh=-refresh=false
	fi
	if [ -f "$case_dir/prior.tf" ]; then
		cp "$case_dir/prior.tf" "$work/hcl/main.tf"
		(cd "$work/hcl" && tfrun apply -auto-approve -input=false -no-color >/dev/null)
		cp "$case_dir/main.tf" "$work/hcl/main.tf"
	fi
	if [ -f "$case_dir/json/main.tf.json" ]; then
		stage "$case_dir" "$work/json"
		rm "$work/json/main.tf"
		cp "$case_dir/json/main.tf.json" "$work/json/main.tf.json"
	fi
	if [ -f "$case_dir/sigma.json" ]; then
		rm -rf "$case_dir/sigma"
		mkdir "$case_dir/sigma"
		runs=$(jq '.runs | length' "$case_dir/sigma.json")
		n=0
		while [ "$n" -lt "$runs" ]; do
			jq ".runs[$n]" "$case_dir/sigma.json" >"$work/run.tfvars.json"
			n=$((n + 1))
			plan "$case_dir" "$work/hcl" "$work/json" "$work/run.tfvars.json" "$case_dir/sigma/$n.plan.json"
			if jq -e '.errored' "$case_dir/sigma/$n.plan.json" >/dev/null; then
				cat "$work/hcl/plan.log" >&2
				echo "${case_dir#"$here"/}: the plan of run $n errored" >&2
				exit 1
			fi
			echo "wrote ${case_dir#"$here"/}/sigma/$n.plan.json"
		done
	else
		vars=
		[ -f "$case_dir/plan.tfvars.json" ] && vars=$case_dir/plan.tfvars.json
		plan "$case_dir" "$work/hcl" "$work/json" "$vars" "$case_dir/plan.json"
		echo "wrote ${case_dir#"$here"/}/plan.json"
	fi
	case "$case_dir" in
	"$here"/13/*) o2 "$case_dir" "$work/hcl" ;;
	esac
	rm -rf "$work"
done
if [ -n "$needs_linux" ]; then
	echo "generate.sh: not planned on macOS, which needs Linux:$needs_linux" >&2
	exit 1
fi
