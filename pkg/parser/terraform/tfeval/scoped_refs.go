/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package tfeval

import (
	"context"
	"slices"
	"strings"

	tfaddress "github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/address"
	"github.com/DataDog/datadog-iac-scanner/pkg/parser/terraform/dynamicblock"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	maxLiteralCandidates = 4
	maxRefTraceDepth     = 16
)

// ScopedIncomplete records exact per-unit uncertainty for absence checks so
// unrelated resource types do not suppress each other.
type ScopedIncomplete struct {
	Parse bool
	Types map[string]bool
	Refs  map[string]bool
}

// MarkType marks resType as having uncertain cardinality in this unit.
func (s *ScopedIncomplete) MarkType(resType string) {
	if resType == "" {
		return
	}
	if s.Types == nil {
		s.Types = make(map[string]bool)
	}
	s.Types[resType] = true
}

// MarkRef marks `"<fromType>.<attrPath>"` as having an unresolved reference.
func (s *ScopedIncomplete) MarkRef(fromType, attrPath string) {
	if fromType == "" || attrPath == "" {
		return
	}
	if s.Refs == nil {
		s.Refs = make(map[string]bool)
	}
	s.Refs[fromType+"."+attrPath] = true
}

// TypedEdgeMap maps targetType -> attrPath -> sorted canonical target IDs
// (for forward edges) or fromType -> attrPath -> sorted source IDs (for reverse
// edges).
type TypedEdgeMap = map[string]map[string][]string

// ScopedEdgeGraph holds all confirmed and inferred forward and reverse edges
// for a single evaluated Terraform root.
type ScopedEdgeGraph struct {
	RefsByIndex               []TypedEdgeMap
	InferredRefsByIndex       []TypedEdgeMap
	ReferencedByIndex         []TypedEdgeMap
	InferredReferencedByIndex []TypedEdgeMap
	Incomplete                ScopedIncomplete
}

// demoteEdges moves every edge of from into to, as possible links: it is how an
// untracked block's certain references are kept as inferred.
func demoteEdges(from, to *TypedEdgeMap) {
	for outer, inners := range *from {
		for inner, ids := range inners {
			for _, id := range ids {
				AddTypedEdge(to, outer, inner, id)
			}
		}
	}
}

// AddTypedEdge inserts id into m[outer][inner] keeping the slice deduplicated
// and sorted.
func AddTypedEdge(m *TypedEdgeMap, outer, inner, id string) {
	if outer == "" || inner == "" || id == "" {
		return
	}
	if *m == nil {
		*m = make(TypedEdgeMap)
	}
	innerMap := (*m)[outer]
	if innerMap == nil {
		innerMap = make(map[string][]string)
		(*m)[outer] = innerMap
	}
	if !slices.Contains(innerMap[inner], id) {
		innerMap[inner] = append(innerMap[inner], id)
		slices.Sort(innerMap[inner])
	}
}

// InvertTypedEdges builds reverse-adjacency maps (`fromType -> attrPath ->
// [sourceID]`) from forward maps (`targetType -> attrPath -> [targetID]`).
// When conditional[srcIdx] is true, edges from that conditional resource are
// placed into conditionalOut (if non-nil) rather than confirmed reverse edges
// so rules do not need to dynamically look up `input.resources[fromType][id]`
// just to check whether a referrer's existence is uncertain.
func InvertTypedEdges(
	ids []string,
	types []string,
	conditional []bool,
	forward []TypedEdgeMap,
	conditionalOut []TypedEdgeMap,
) []TypedEdgeMap {
	idxByID := make(map[string]int, len(ids))
	for i, id := range ids {
		idxByID[id] = i
	}
	reverse := make([]TypedEdgeMap, len(ids))
	for srcIdx, fwd := range forward {
		if len(fwd) == 0 {
			continue
		}
		srcID := ids[srcIdx]
		srcType := types[srcIdx]
		isCond := srcIdx < len(conditional) && conditional[srcIdx] && conditionalOut != nil
		for _, byAttr := range fwd {
			for attrPath, targetIDs := range byAttr {
				for _, targetID := range targetIDs {
					if targetIdx, ok := idxByID[targetID]; ok {
						if isCond {
							AddTypedEdge(&conditionalOut[targetIdx], srcType, attrPath, srcID)
						} else {
							AddTypedEdge(&reverse[targetIdx], srcType, attrPath, srcID)
						}
					}
				}
			}
		}
	}
	return reverse
}

// HasTypedEdgeForAttr reports whether m (`targetType -> attrPath -> [id]`)
// already contains any target IDs recorded for attrPath across any target type.
func HasTypedEdgeForAttr(m TypedEdgeMap, attrPath string) bool {
	for _, byAttr := range m {
		if len(byAttr[attrPath]) > 0 {
			return true
		}
	}
	return false
}

// LiteralCandidate is one cross-type literal-name reference match.
type LiteralCandidate struct {
	ID   string
	Type string
	// Provider identifies the provider configuration of the resource; a
	// unique literal match under the same one can be a confirmed link.
	Provider string
	// Region is the resource's effective region (see ResourceRegion). An AWS
	// resource is region-scoped, so a confirmed link needs both regions known
	// and equal.
	Region EffectiveRegion
}

// EffectiveRegion is the region a resource acts in. Known is false when the
// region cannot be known before apply.
type EffectiveRegion struct {
	Name  string
	Known bool
}

// literalIdentityAttrs are the arguments of a resource whose literal values the
// literal index registers: the value of one of them, written in another
// resource, is a possible link to it. The link is confirmed only when that
// argument also names the target type (see LiteralMatchIsCertain).
var literalIdentityAttrs = []string{"bucket", "name", "id", "url", "role_definition_resource_id"}

// LiteralIdentityAttrs are the arguments of a resource whose literal values
// the literal index registers.
func LiteralIdentityAttrs() []string {
	return literalIdentityAttrs
}

// ResourceRegion is the effective region of r: its region argument when it
// sets one, else the region of its provider configuration. Known is false when
// either cannot be known before apply.
func ResourceRegion(r *ResolvedResource) EffectiveRegion {
	if v, ok := r.scopeAttributes()["region"]; ok {
		u, _ := v.UnmarkDeep()
		switch {
		case !u.IsKnown():
			return EffectiveRegion{}
		case !u.IsNull() && u.Type() == cty.String:
			return EffectiveRegion{Name: u.AsString(), Known: true}
		case !u.IsNull():
			return EffectiveRegion{}
		}
	}
	region, unknown := r.Provider.Region()
	return EffectiveRegion{Name: region, Known: !unknown}
}

// LiteralMatchIsCertain reports whether a resource of type refType, whose
// argument refAttr holds the literal name of candidate cand, is certainly linked
// to it rather than possibly. That takes the same provider configuration, an
// argument that names the candidate's type (literalArgNamesType), and, for an
// AWS resource on either side, both effective regions known and equal.
func LiteralMatchIsCertain(refType, refAttr, refProvider string, refRegion EffectiveRegion, cand LiteralCandidate) bool {
	if cand.Provider != refProvider || !literalArgNamesType(refAttr, cand.Type) {
		return false
	}
	if !isAWSType(cand.Type) && !isAWSType(refType) {
		return true
	}
	return refRegion.Known && cand.Region.Known && refRegion.Name == cand.Region.Name
}

// ArgumentNamesType reports whether the argument attr (its last path segment)
// names a resource of type resType, as for a literal-name link
// (literalArgNamesType). A Plan JSON reference cannot tell a bare reference from
// a template that embeds it, so the plan producer certifies a reference only
// through such an argument.
func ArgumentNamesType(attr, resType string) bool {
	if i := strings.LastIndex(attr, "."); i >= 0 {
		attr = attr[i+1:]
	}
	return literalArgNamesType(attr, resType)
}

// literalArgNamesType reports whether the argument attr names a resource of
// type resType: it is one of the identity arguments, or it names the type by
// one of the short names of the type (the type minus its provider prefix, minus
// its leading service too, its last segment), in the forms of
// literalNameSuffixes: the bare name, or with a suffix such as "_id" or
// "_names". The argument may also end with "_" and such a form, as in
// `virtual_network_subnet_ids` for azurerm_subnet. `aws_iam_role` is named by
// `role`, `role_id` or `role_arn`; `aws_cloudwatch_log_group` by `log_group_name`.
func literalArgNamesType(attr, resType string) bool {
	// role_definition_resource_id is the one identity argument that names its
	// type by a form the short names do not give (azurerm_role_definition).
	if attr == "role_definition_resource_id" && resType == "azurerm_role_definition" {
		return true
	}
	rest := resType
	if i := strings.Index(rest, "_"); i >= 0 {
		rest = rest[i+1:]
	}
	shorts := []string{rest}
	if i := strings.Index(rest, "_"); i >= 0 {
		shorts = append(shorts, rest[i+1:])
	}
	if i := strings.LastIndex(resType, "_"); i >= 0 {
		shorts = append(shorts, resType[i+1:])
	}
	for _, short := range shorts {
		if long, ok := literalShortNameAliases[short]; ok {
			shorts = append(shorts, long)
		}
	}
	for _, short := range shorts {
		for _, suffix := range literalNameSuffixes {
			form := short + suffix
			if attr == form || strings.HasSuffix(attr, "_"+form) {
				return true
			}
		}
	}
	return false
}

// literalShortNameAliases are the spelled-out names arguments use for the
// abbreviated types: aws_lb and aws_alb are named by load_balancer_arn.
var literalShortNameAliases = map[string]string{"lb": loadBalancerName, "alb": loadBalancerName}

const loadBalancerName = "load_balancer"

// literalNameSuffixes are the suffixes an argument naming a resource by a short
// type name may carry: the name itself, and its identifier, name or ARN, singular
// or plural.
var literalNameSuffixes = []string{"", "_id", "_ids", "_name", "_names", "_arn", "_arns", "_url"}

// isAWSType reports whether resType is an AWS resource, which is region-scoped.
func isAWSType(resType string) bool {
	return strings.HasPrefix(strings.TrimPrefix(resType, tfaddress.KindData+"."), "aws_")
}

// azureResourceGroupID is the Azure resource ID of a resource group, without
// its subscription and in lower case (Azure IDs are case-insensitive).
const azureResourceGroupID = "/resourcegroups/{name}"

// azureProviderPaths gives, for Azure resource types rules link to, their
// resource ID below their resource group's providers path, in lower case:
// {arg} stands for the value of the argument. A literal ID written in another
// resource links to the resource it names.
var azureProviderPaths = map[string]string{
	"azurerm_storage_account":            "microsoft.storage/storageaccounts/{name}",
	"azurerm_key_vault":                  "microsoft.keyvault/vaults/{name}",
	"azurerm_mssql_server":               "microsoft.sql/servers/{name}",
	"azurerm_sql_server":                 "microsoft.sql/servers/{name}",
	"azurerm_network_security_group":     "microsoft.network/networksecuritygroups/{name}",
	"azurerm_virtual_network":            "microsoft.network/virtualnetworks/{name}",
	"azurerm_subnet":                     "microsoft.network/virtualnetworks/{virtual_network_name}/subnets/{name}",
	"azurerm_kubernetes_cluster":         "microsoft.containerservice/managedclusters/{name}",
	"azurerm_postgresql_server":          "microsoft.dbforpostgresql/servers/{name}",
	"azurerm_mysql_server":               "microsoft.dbformysql/servers/{name}",
	"azurerm_cosmosdb_account":           "microsoft.documentdb/databaseaccounts/{name}",
	"azurerm_redis_cache":                "microsoft.cache/redis/{name}",
	"azurerm_container_registry":         "microsoft.containerregistry/registries/{name}",
	"azurerm_log_analytics_workspace":    "microsoft.operationalinsights/workspaces/{name}",
	"azurerm_eventhub_namespace":         "microsoft.eventhub/namespaces/{name}",
	"azurerm_linux_web_app":              "microsoft.web/sites/{name}",
	"azurerm_windows_web_app":            "microsoft.web/sites/{name}",
	"azurerm_app_service":                "microsoft.web/sites/{name}",
	"azurerm_linux_function_app":         "microsoft.web/sites/{name}",
	"azurerm_windows_function_app":       "microsoft.web/sites/{name}",
	"azurerm_function_app":               "microsoft.web/sites/{name}",
	"azurerm_linux_virtual_machine":      "microsoft.compute/virtualmachines/{name}",
	"azurerm_windows_virtual_machine":    "microsoft.compute/virtualmachines/{name}",
	"azurerm_virtual_machine":            "microsoft.compute/virtualmachines/{name}",
	"azurerm_managed_disk":               "microsoft.compute/disks/{name}",
	"azurerm_public_ip":                  "microsoft.network/publicipaddresses/{name}",
	"azurerm_network_interface":          "microsoft.network/networkinterfaces/{name}",
	"azurerm_application_gateway":        "microsoft.network/applicationgateways/{name}",
	"azurerm_user_assigned_identity":     "microsoft.managedidentity/userassignedidentities/{name}",
	"azurerm_service_plan":               "microsoft.web/serverfarms/{name}",
	"azurerm_app_service_plan":           "microsoft.web/serverfarms/{name}",
	"azurerm_mssql_managed_instance":     "microsoft.sql/managedinstances/{name}",
	"azurerm_data_factory":               "microsoft.datafactory/factories/{name}",
	"azurerm_search_service":             "microsoft.search/searchservices/{name}",
	"azurerm_servicebus_namespace":       "microsoft.servicebus/namespaces/{name}",
	"azurerm_frontdoor":                  "microsoft.network/frontdoors/{name}",
	"azurerm_cdn_frontdoor_profile":      "microsoft.cdn/profiles/{name}",
	"azurerm_api_management":             "microsoft.apimanagement/service/{name}",
	"azurerm_batch_account":              "microsoft.batch/batchaccounts/{name}",
	"azurerm_synapse_workspace":          "microsoft.synapse/workspaces/{name}",
	"azurerm_databricks_workspace":       "microsoft.databricks/workspaces/{name}",
	"azurerm_machine_learning_workspace": "microsoft.machinelearningservices/workspaces/{name}",
}

// AzureIDKey returns the literal key of a resource of resType: its Azure
// resource ID as LiteralCandidateIndex.Lookup normalizes literal IDs, built
// with arg, which returns a known string argument. ok is false for a type
// without a template or a missing argument.
func AzureIDKey(resType string, arg func(name string) (string, bool)) (key string, ok bool) {
	tmpl := azureResourceGroupID
	if resType != "azurerm_resource_group" {
		path, known := azureProviderPaths[resType]
		if !known {
			return "", false
		}
		tmpl = "/resourcegroups/{resource_group_name}/providers/" + path
	}
	var b strings.Builder
	for rest := tmpl; rest != ""; {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			b.WriteString(rest)
			break
		}
		closing := strings.IndexByte(rest[open:], '}') + open
		b.WriteString(rest[:open])
		v, known := arg(rest[open+1 : closing])
		if !known || v == "" || strings.Contains(v, "/") {
			return "", false
		}
		b.WriteString(strings.ToLower(v))
		rest = rest[closing+1:]
	}
	return b.String(), true
}

// normalizeLiteral returns the key a literal value is looked up by: an Azure
// resource ID loses its subscription (rarely known in configuration) and its
// case; any other value is unchanged.
func normalizeLiteral(s string) string {
	const subscriptions = "/subscriptions/"
	if len(s) <= len(subscriptions) || !strings.EqualFold(s[:len(subscriptions)], subscriptions) {
		return s
	}
	rest := s[len(subscriptions):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return s
	}
	return strings.TrimRight(strings.ToLower(rest[slash:]), "/")
}

// LiteralCandidateIndex indexes resources by the literal values of their
// identity arguments (LiteralIdentityAttrs) for cross-type inferred reference
// matching, tracking truncated candidate lists so exhausted lookups fail safe
// via open_refs.
type LiteralCandidateIndex struct {
	byLiteral map[string][]LiteralCandidate
	truncated map[string]bool
}

// NewLiteralCandidateIndex creates an empty LiteralCandidateIndex.
func NewLiteralCandidateIndex() *LiteralCandidateIndex {
	return &LiteralCandidateIndex{
		byLiteral: make(map[string][]LiteralCandidate),
		truncated: make(map[string]bool),
	}
}

// AddCandidate registers candidate c for literal name s.
func (l *LiteralCandidateIndex) AddCandidate(s string, c LiteralCandidate) {
	if s == "" || c.ID == "" {
		return
	}
	for _, existing := range l.byLiteral[s] {
		if existing.ID == c.ID {
			return
		}
	}
	if len(l.byLiteral[s]) < maxLiteralCandidates {
		l.byLiteral[s] = append(l.byLiteral[s], c)
	} else {
		l.truncated[s] = true
	}
}

// Lookup returns cross-type candidates matching literal s (excluding selfID and
// selfType), along with whether the candidate bucket was truncated.
func (l *LiteralCandidateIndex) Lookup(s, selfType, selfID string) (targets []LiteralCandidate, truncated bool) {
	if s == "" {
		return nil, false
	}
	s = normalizeLiteral(s)
	for _, c := range l.byLiteral[s] {
		if c.ID == selfID || c.Type == selfType {
			continue
		}
		targets = append(targets, c)
	}
	return targets, l.truncated[s]
}

// ScopedResourceType returns the canonical scoped type key for r (`<type>` for
// managed resources, `data.<type>` for data sources).
func ScopedResourceType(r *ResolvedResource) string {
	if r.Data {
		return tfaddress.KindData + "." + r.Type
	}
	return r.Type
}

// ResolveScopedRefsWithIDs resolves confirmed and inferred references using
// pre-computed canonical IDs from AssignScopedIDs.
func ResolveScopedRefsWithIDs(
	ctx context.Context,
	resIDs []string,
	hasDuplicateIDs bool,
	resources []ResolvedResource,
) ScopedEdgeGraph {
	idx := newRootRefIndex(resources, resIDs)
	graph := ScopedEdgeGraph{
		RefsByIndex:         make([]TypedEdgeMap, len(resources)),
		InferredRefsByIndex: make([]TypedEdgeMap, len(resources)),
		Incomplete:          ScopedIncomplete{Parse: hasDuplicateIDs},
	}
	types := make([]string, len(resources))
	conditional := make([]bool, len(resources))

	for i := range resources {
		if ctx.Err() != nil {
			break
		}
		r := &resources[i]
		resType := ScopedResourceType(r)
		types[i] = resType
		if HasUnknownCardinality(r) {
			conditional[i] = true
			graph.Incomplete.MarkType(resType)
		}
		evalCtx := scopedEvalContext(r)
		resolveSingleResourceRefs(idx, r, resIDs[i], resType, evalCtx, &graph.RefsByIndex[i], &graph.InferredRefsByIndex[i], &graph.Incomplete)
	}

	graph.InferredReferencedByIndex = InvertTypedEdges(resIDs, types, nil, graph.InferredRefsByIndex, nil)
	graph.ReferencedByIndex = InvertTypedEdges(resIDs, types, conditional, graph.RefsByIndex, graph.InferredReferencedByIndex)
	attachRootOutputReverseEdges(idx, resIDs, &graph)
	return graph
}

// attachRootOutputReverseEdges traces root-module `output` value expressions
// and records `"output" -> "value" -> ["output.<name>"]` reverse edges on every
// exported target resource so unused-resource rules (e.g. security groups)
// recognize resources exported to external stacks without needing a separate
// top-level outputs payload.
func attachRootOutputReverseEdges(idx *rootRefIndex, resIDs []string, graph *ScopedEdgeGraph) {
	rootScope := idx.scopeByModule[""]
	if rootScope == nil || len(rootScope.Outputs) == 0 {
		return
	}
	idxByID := make(map[string]int, len(resIDs))
	for i, id := range resIDs {
		idxByID[id] = i
	}
	rootCtx := scopeEvalContext(rootScope)
	for outName, expr := range rootScope.Outputs {
		targets, open := idx.traceExpr("", expr, nil, rootCtx, make(map[string]bool), 0)
		for _, targetID := range targets {
			if targetIdx, ok := idxByID[targetID]; ok {
				AddTypedEdge(&graph.ReferencedByIndex[targetIdx], tfaddress.KindOutput, "value", tfaddress.KindOutput+"."+outName)
			}
		}
		if open {
			graph.Incomplete.MarkRef(tfaddress.KindOutput, "value")
		}
	}
}

func resolveSingleResourceRefs(
	idx *rootRefIndex,
	r *ResolvedResource,
	selfID string,
	resType string,
	evalCtx *hcl.EvalContext,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	if r.scopeBody() != nil {
		if feAttr := r.scopeBody().Attributes[metaArgForEach]; feAttr != nil {
			idx.curForEachExpr = feAttr.Expr
			idx.curInstanceKey = r.InstanceKey
			idx.curForEachModAddr = r.ModuleAddress
			defer func() {
				idx.curForEachExpr = nil
				idx.curInstanceKey = cty.NilVal
				idx.curForEachModAddr = ""
			}()
		}
		isJSON := strings.HasSuffix(strings.ToLower(r.DefinedIn), ".json")
		traceBodyRefs(idx, r.ModuleAddress, r.scopeBody(), r.scopeCounts(), "", evalCtx, resType, isJSON, confirmed, inferred, incomplete)
	}
	resolveLiteralFallbackRefs(idx, r, selfID, resType, confirmed, inferred, incomplete)
}

func traceBodyRefs(
	idx *rootRefIndex,
	modAddr string,
	body *hclsyntax.Body,
	counts DynamicCounts,
	prefix string,
	evalCtx *hcl.EvalContext,
	resType string,
	isJSON bool,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	if body == nil {
		return
	}
	for attrName, attr := range body.Attributes {
		if prefix == "" && isMetaAttr(attrName) {
			continue
		}
		attrPath := joinBlockPath(prefix, attrName)
		if isJSON && traceJSONNestedBlockAttrRef(idx, modAddr, attrName, attrPath, attr.Expr, evalCtx, resType, confirmed, inferred, incomplete) {
			continue
		}
		traceAttrRef(idx, modAddr, attrPath, attr.Expr, evalCtx, resType, confirmed, inferred, incomplete)
	}
	for _, b := range body.Blocks {
		if b.Type == blockTypeDynamic {
			traceDynamicBlockRefs(idx, modAddr, b, counts, prefix, evalCtx, resType, isJSON, confirmed, inferred, incomplete)
			continue
		}
		traceBodyRefs(idx, modAddr, b.Body, counts, joinBlockPath(prefix, b.Type), evalCtx, resType, isJSON, confirmed, inferred, incomplete)
	}
}

// traceDynamicBlockRefs traces the references of the content of b, a dynamic
// block of body at prefix (traceBodyRefs).
func traceDynamicBlockRefs(
	idx *rootRefIndex,
	modAddr string,
	b *hclsyntax.Block,
	counts DynamicCounts,
	prefix string,
	evalCtx *hcl.EvalContext,
	resType string,
	isJSON bool,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	gen := dynamicblock.GeneratedType(b)
	if gen == "" {
		return
	}
	count, tracked := counts[b]
	if tracked && count == 0 {
		return
	}
	content := dynamicContentBody(b)
	// An expanded dynamic block's content depends on per-iteration
	// bindings that cannot be correlated without re-running expansion;
	// mark any attribute inside it that references variables as open so
	// absence rules never false-positive. A dynamic block with unknown
	// for_each is one block of its content: its references trace as
	// those of any block.
	if tracked && count != unknownDynamicCount && count != keptAsWritten {
		markDynamicContentRefsOpen(content, joinBlockPath(prefix, gen), resType, incomplete)
		return
	}
	if !tracked {
		// Untracked: whether the block exists is unknown, so its
		// references are possible links only.
		certain := TypedEdgeMap{}
		traceBodyRefs(idx, modAddr, content, counts, joinBlockPath(prefix, gen), evalCtx, resType, isJSON, &certain, inferred, incomplete)
		demoteEdges(&certain, inferred)
		return
	}
	traceBodyRefs(idx, modAddr, content, counts, joinBlockPath(prefix, gen), evalCtx, resType, isJSON, confirmed, inferred, incomplete)
}

// isJSONOrdinaryMapAttr reports attribute names that represent free-form maps
// rather than nested Terraform blocks in .tf.json files (where Terraform JSON
// syntax is otherwise schema-ambiguous between map attributes and nested
// blocks). References inside ordinary maps stay anchored at the map attribute
// path just like native HCL.
func isJSONOrdinaryMapAttr(resType, name string) bool {
	baseType := strings.TrimPrefix(resType, tfaddress.KindData+".")
	switch name {
	case "tags", "tags_all", "default_tags", "labels", "effective_labels",
		"annotations", "variables", "triggers", "triggers_replace",
		"match_labels", "node_selector", "selector", tfaddress.KindData, "string_data",
		"binary_data", "dimensions", "headers":
		return true
	case "environment":
		return baseType != "aws_lambda_function"
	case "metadata":
		return !strings.HasPrefix(baseType, "kubernetes_") && !strings.HasPrefix(baseType, "helm_")
	case "parameters":
		return strings.Contains(baseType, "cloudformation") || strings.Contains(baseType, "template_deployment")
	case "input":
		return baseType == "terraform_data"
	default:
		return false
	}
}

// traceJSONNestedBlockAttrRef descends into object or list-of-object attributes
// produced by jsonBodyToHCL for .tf.json files so nested block references (e.g.
// logging.target_bucket) and open-ref markers match native HCL paths. Returns
// false for ordinary maps/collection attributes or expressions with non-static
// keys so the caller traces the expression under attrPath.
func traceJSONNestedBlockAttrRef(
	idx *rootRefIndex,
	modAddr, attrName, attrPath string,
	expr hclsyntax.Expression,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) bool {
	if isJSONOrdinaryMapAttr(resType, attrName) {
		return false
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		return traceJSONObjectBlockRef(idx, modAddr, attrPath, e, evalCtx, resType, confirmed, inferred, incomplete)
	case *hclsyntax.TupleConsExpr:
		if len(e.Exprs) == 0 {
			return false
		}
		for _, elem := range e.Exprs {
			obj, ok := elem.(*hclsyntax.ObjectConsExpr)
			if !ok || !allStaticObjectKeys(obj, evalCtx) {
				return false
			}
		}
		for _, elem := range e.Exprs {
			obj := elem.(*hclsyntax.ObjectConsExpr)
			traceJSONObjectBlockRef(idx, modAddr, attrPath, obj, evalCtx, resType, confirmed, inferred, incomplete)
		}
		return true
	default:
		return false
	}
}

func allStaticObjectKeys(obj *hclsyntax.ObjectConsExpr, evalCtx *hcl.EvalContext) bool {
	if len(obj.Items) == 0 {
		return false
	}
	for _, item := range obj.Items {
		if k, ok := objectConsKeyString(item.KeyExpr, evalCtx); !ok || k == "" {
			return false
		}
	}
	return true
}

func traceJSONObjectBlockRef(
	idx *rootRefIndex,
	modAddr, attrPath string,
	obj *hclsyntax.ObjectConsExpr,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) bool {
	if !allStaticObjectKeys(obj, evalCtx) {
		return false
	}
	for _, item := range obj.Items {
		k, _ := objectConsKeyString(item.KeyExpr, evalCtx)
		nestedPath := joinBlockPath(attrPath, k)
		if traceJSONNestedBlockAttrRef(idx, modAddr, k, nestedPath, item.ValueExpr, evalCtx, resType, confirmed, inferred, incomplete) {
			continue
		}
		traceAttrRef(idx, modAddr, nestedPath, item.ValueExpr, evalCtx, resType, confirmed, inferred, incomplete)
	}
	return true
}

func traceAttrRef(
	idx *rootRefIndex,
	modAddr, attrPath string,
	expr hclsyntax.Expression,
	evalCtx *hcl.EvalContext,
	resType string,
	confirmed, inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	targets, inferredTargets, open := idx.traceExprWithInferred(modAddr, expr, nil, evalCtx, make(map[string]bool), 0)
	for _, targetID := range targets {
		if targetType, ok := idx.typeByID[targetID]; ok {
			AddTypedEdge(confirmed, targetType, attrPath, targetID)
		} else if IsExternalModuleOutputID(targetID) {
			AddTypedEdge(inferred, ScopedTypeOutput, attrPath, targetID)
		}
	}
	for _, targetID := range inferredTargets {
		if targetType, ok := idx.typeByID[targetID]; ok {
			AddTypedEdge(inferred, targetType, attrPath, targetID)
		} else if IsExternalModuleOutputID(targetID) {
			AddTypedEdge(inferred, ScopedTypeOutput, attrPath, targetID)
		}
	}
	if open {
		incomplete.MarkRef(resType, attrPath)
	}
}

// IsExternalModuleOutputID reports whether id is a canonical output address
// (`module.<name>.output.<out>`) emitted for an unexpanded external module.
func IsExternalModuleOutputID(id string) bool {
	return strings.HasPrefix(id, tfaddress.KindModule+".") && strings.Contains(id, "."+tfaddress.KindOutput+".")
}

func markDynamicContentRefsOpen(body *hclsyntax.Body, prefix, resType string, incomplete *ScopedIncomplete) {
	if body == nil {
		return
	}
	for attrName, attr := range body.Attributes {
		if exprHasReferenceVars(attr.Expr) {
			incomplete.MarkRef(resType, joinBlockPath(prefix, attrName))
		}
	}
	for _, b := range body.Blocks {
		if b.Type == blockTypeDynamic {
			if gen := dynamicblock.GeneratedType(b); gen != "" {
				markDynamicContentRefsOpen(dynamicContentBody(b), joinBlockPath(prefix, gen), resType, incomplete)
			}
			continue
		}
		markDynamicContentRefsOpen(b.Body, joinBlockPath(prefix, b.Type), resType, incomplete)
	}
}

func resolveLiteralFallbackRefs(
	idx *rootRefIndex,
	r *ResolvedResource,
	selfID string,
	resType string,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	ref := literalReferrer{resType: resType, provider: ProviderKey(r.Provider), region: ResourceRegion(r)}
	for attrName, val := range r.scopeAttributes() {
		unmarked, _ := val.UnmarkDeep()
		isScalar := unmarked.IsKnown() && !unmarked.IsNull() && unmarked.Type() == cty.String
		if isScalar && HasTypedEdgeForAttr(*confirmed, attrName) {
			continue
		}
		ref.attr = attrName
		for _, s := range extractKnownStrings(val) {
			applyLiteralFallbackString(idx, s, ref, selfID, confirmed, inferred, incomplete)
		}
	}
}

// ProviderKey identifies a provider configuration (its name, alias and the
// file declaring it); "" is the implicit default provider.
func ProviderKey(p *ProviderConfig) string {
	if p == nil {
		return ""
	}
	return p.Name + "." + p.Alias + "@" + p.DefinedIn
}

func extractKnownStrings(val cty.Value) []string {
	unmarked, _ := val.UnmarkDeep()
	if !unmarked.IsKnown() || unmarked.IsNull() {
		return nil
	}
	ty := unmarked.Type()
	if ty == cty.String {
		if s := unmarked.AsString(); s != "" {
			return []string{s}
		}
		return nil
	}
	if !ty.IsListType() && !ty.IsTupleType() && !ty.IsSetType() {
		return nil
	}
	var out []string
	for it := unmarked.ElementIterator(); it.Next(); {
		_, ev := it.Element()
		ev, _ = ev.UnmarkDeep()
		if ev.IsKnown() && !ev.IsNull() && ev.Type() == cty.String {
			if s := ev.AsString(); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// literalReferrer is the argument of a resource that may hold a literal name.
type literalReferrer struct {
	resType, attr, provider string
	region                  EffectiveRegion
}

// applyLiteralFallbackString links ref.attr to the resource whose identity the
// literal s is: a confirmed link when s names exactly one resource and
// LiteralMatchIsCertain holds, and a possible link otherwise.
func applyLiteralFallbackString(
	idx *rootRefIndex,
	s string,
	ref literalReferrer,
	selfID string,
	confirmed *TypedEdgeMap,
	inferred *TypedEdgeMap,
	incomplete *ScopedIncomplete,
) {
	cands, truncated := idx.literals.Lookup(s, ref.resType, selfID)
	switch len(cands) {
	case 1:
		c := cands[0]
		switch {
		case truncated:
			incomplete.MarkRef(ref.resType, ref.attr)
		case slices.Contains((*confirmed)[c.Type][ref.attr], c.ID):
		case LiteralMatchIsCertain(ref.resType, ref.attr, ref.provider, ref.region, c):
			AddTypedEdge(confirmed, c.Type, ref.attr, c.ID)
		default:
			AddTypedEdge(inferred, c.Type, ref.attr, c.ID)
		}
	case 0:
		if truncated {
			incomplete.MarkRef(ref.resType, ref.attr)
		}
	default:
		incomplete.MarkRef(ref.resType, ref.attr)
	}
}

type indexedResource struct {
	res *ResolvedResource
	id  string
}

type childCallRecord struct {
	childAddr string
	callSite  CallSite
}

type rootRefIndex struct {
	byModuleBlock         map[string]map[string][]indexedResource
	typeByID              map[string]string
	duplicateIDs          map[string]bool
	scopeByModule         map[string]*ModuleScope
	callSiteByChild       map[string]CallSite
	parentByModule        map[string]string
	childrenByParentLabel map[string]map[string][]childCallRecord
	literals              *LiteralCandidateIndex
	walkedScopes          map[string]bool
	curForEachExpr        hclsyntax.Expression
	curInstanceKey        cty.Value
	curForEachModAddr     string
}

func newRootRefIndex(resources []ResolvedResource, resIDs []string) *rootRefIndex {
	idx := &rootRefIndex{
		byModuleBlock:         make(map[string]map[string][]indexedResource),
		typeByID:              make(map[string]string, len(resources)),
		duplicateIDs:          make(map[string]bool),
		scopeByModule:         make(map[string]*ModuleScope),
		callSiteByChild:       make(map[string]CallSite),
		parentByModule:        make(map[string]string),
		childrenByParentLabel: make(map[string]map[string][]childCallRecord),
		literals:              NewLiteralCandidateIndex(),
		walkedScopes:          make(map[string]bool),
	}
	baseCounts := make(map[string]int, len(resources))
	for i := range resources {
		baseCounts[CanonicalAddress(&resources[i])]++
	}
	for i := range resources {
		if baseCounts[CanonicalAddress(&resources[i])] > 1 {
			idx.duplicateIDs[resIDs[i]] = true
		}
		idx.registerResource(&resources[i], resIDs[i])
	}
	return idx
}

func (idx *rootRefIndex) registerResource(r *ResolvedResource, resID string) {
	kind := tfaddress.KindResource
	resType := ScopedResourceType(r)
	if r.Data {
		kind = tfaddress.KindData
	}
	idx.typeByID[resID] = resType

	base := ResourceBaseName(r.Name)
	blockKey := kind + "." + r.Type + "." + base
	if idx.byModuleBlock[r.ModuleAddress] == nil {
		idx.byModuleBlock[r.ModuleAddress] = make(map[string][]indexedResource)
	}
	idx.byModuleBlock[r.ModuleAddress][blockKey] = append(
		idx.byModuleBlock[r.ModuleAddress][blockKey],
		indexedResource{res: r, id: resID},
	)

	idx.registerProvenance(r.ModuleAddress, r.Scope, r.CallChain)

	if !r.Data {
		for _, nameAttr := range LiteralIdentityAttrs() {
			val, ok := r.scopeAttributes()[nameAttr]
			if !ok {
				continue
			}
			val, _ = val.UnmarkDeep()
			if !val.IsKnown() || val.IsNull() || val.Type() != cty.String {
				continue
			}
			idx.literals.AddCandidate(val.AsString(), LiteralCandidate{
				ID: resID, Type: resType, Provider: ProviderKey(r.Provider), Region: ResourceRegion(r),
			})
		}
		if key, ok := AzureIDKey(resType, func(name string) (string, bool) {
			return knownStringAttr(r.scopeAttributes(), name)
		}); ok {
			idx.literals.AddCandidate(key, LiteralCandidate{ID: resID, Type: resType, Provider: ProviderKey(r.Provider), Region: ResourceRegion(r)})
		}
	}
}

// knownStringAttr returns the value of attrs[name] when it is a known string.
func knownStringAttr(attrs map[string]cty.Value, name string) (string, bool) {
	v, ok := attrs[name]
	if !ok {
		return "", false
	}
	v, _ = v.UnmarkDeep()
	if !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

// registerProvenance walks both the resource's CallChain and evaluated child
// ModuleScopes once per module address so output-only child modules (with zero
// resources) are indexed identically to resource-bearing modules.
func (idx *rootRefIndex) registerProvenance(modAddr string, scope *ModuleScope, chain []CallSite) {
	parentAddr := ""
	for i := range chain {
		hop := &chain[i]
		if hop.Caller != nil {
			idx.indexScope(parentAddr, hop.Caller)
		}
		childAddr := idx.recordCallHop(parentAddr, hop)
		parentAddr = childAddr
	}
	if scope != nil {
		idx.indexScope(modAddr, scope)
	}
}

func (idx *rootRefIndex) indexScope(modAddr string, scope *ModuleScope) {
	if scope == nil {
		return
	}
	if idx.scopeByModule[modAddr] == nil {
		idx.scopeByModule[modAddr] = scope
	}
	if idx.walkedScopes[modAddr] {
		return
	}
	idx.walkedScopes[modAddr] = true
	for i := range scope.childCalls {
		cc := &scope.childCalls[i]
		childAddr := idx.recordCallHop(modAddr, &cc.callSite)
		if cc.scope != nil {
			idx.indexScope(childAddr, cc.scope)
		}
	}
}

func (idx *rootRefIndex) recordCallHop(parentAddr string, hop *CallSite) string {
	inst := moduleInstance{key: hop.InstanceKey}
	if hop.InstanceKey != cty.NilVal && !hop.InstanceKey.IsKnown() {
		inst.unknownKey = true
	}
	childAddr := inst.address(parentAddr, hop.ModuleName)
	if _, seen := idx.callSiteByChild[childAddr]; !seen {
		idx.callSiteByChild[childAddr] = *hop
		idx.parentByModule[childAddr] = parentAddr
		if idx.childrenByParentLabel[parentAddr] == nil {
			idx.childrenByParentLabel[parentAddr] = make(map[string][]childCallRecord)
		}
		idx.childrenByParentLabel[parentAddr][hop.ModuleName] = append(
			idx.childrenByParentLabel[parentAddr][hop.ModuleName],
			childCallRecord{childAddr: childAddr, callSite: *hop},
		)
	}
	return childAddr
}

// traceExprWithInferred resolves confirmed targets plus block-scoped inferred
// targets (e.g. indexing into a known block whose count/for_each is partially
// unknown so only that block's placeholder is marked inferred without setting
// root-wide incomplete.refs for unrelated resources).
func (idx *rootRefIndex) traceExprWithInferred(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) (targets, inferred []string, open bool) {
	if tuple, ok := expr.(*hclsyntax.TupleConsExpr); ok && len(tail) == 0 {
		for _, elem := range tuple.Exprs {
			t, inf, o := idx.traceExprWithInferred(modAddr, elem, nil, evalCtx, visited, depth+1)
			targets = appendUniqueStrings(targets, t)
			inferred = appendUniqueStrings(inferred, inf)
			if o {
				open = true
			}
		}
		return targets, inferred, open
	}
	if scopeTrav, ok := expr.(*hclsyntax.ScopeTraversalExpr); ok {
		full := appendTraversal(scopeTrav.Traversal, tail)
		if inf, handled := idx.traceBlockWithUnknownKey(modAddr, full); handled {
			return nil, inf, false
		}
	}
	targets, open = idx.traceExpr(modAddr, expr, tail, evalCtx, visited, depth)
	return targets, nil, open
}

func appendUniqueStrings(dst, src []string) []string {
	for _, s := range src {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

// traceBlockWithUnknownKey handles `resource_type.label[key].id` when `label`
// exists in modAddr as an unknown-cardinality placeholder: the expression can
// only ever target that block, so emitting it as an inferred edge avoids
// poisoning root-wide incomplete.refs for unrelated resources of the same type.
func (idx *rootRefIndex) traceBlockWithUnknownKey(modAddr string, trav hcl.Traversal) (inferred []string, handled bool) {
	kind := tfaddress.KindResource
	steps := trav
	if len(steps) >= 3 && steps.RootName() == tfaddress.KindData {
		kind = tfaddress.KindData
		steps = steps[1:]
	}
	if len(steps) < 3 {
		return nil, false
	}
	if _, isIdx := steps[2].(hcl.TraverseIndex); !isIdx {
		return nil, false
	}
	typeName := traversalStepName(steps[0])
	baseName := traversalStepName(steps[1])
	if typeName == "" || baseName == "" {
		return nil, false
	}
	cands := idx.byModuleBlock[modAddr][kind+"."+typeName+"."+baseName]
	if !hasAnyUnknownInstanceKey(cands) {
		return nil, false
	}
	if len(steps) > 3 {
		if attrName := traversalStepName(steps[3]); attrName != "" && !IsResourceIdentityAttrForType(typeName, attrName) {
			return nil, false
		}
	}
	for _, c := range cands {
		inferred = append(inferred, c.id)
	}
	return inferred, true
}

func hasAnyUnknownInstanceKey(cands []indexedResource) bool {
	for _, c := range cands {
		if c.res.InstanceKey != cty.NilVal && !c.res.InstanceKey.IsKnown() {
			return true
		}
	}
	return false
}

func (idx *rootRefIndex) traceExpr(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) (targets []string, open bool) {
	if expr == nil || depth > maxRefTraceDepth {
		return nil, depth > maxRefTraceDepth
	}
	switch e := expr.(type) {
	case *hclsyntax.LiteralValueExpr:
		return nil, false
	case *hclsyntax.ParenthesesExpr:
		return idx.traceExpr(modAddr, e.Expression, tail, evalCtx, visited, depth+1)
	case *hclsyntax.ConditionalExpr:
		return idx.traceConditional(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.ScopeTraversalExpr:
		return idx.traceTraversal(modAddr, appendTraversal(e.Traversal, tail), evalCtx, visited, depth)
	case *hclsyntax.RelativeTraversalExpr:
		return idx.traceExpr(modAddr, e.Source, appendTraversal(e.Traversal, tail), evalCtx, visited, depth+1)
	case *hclsyntax.SplatExpr:
		return idx.traceSplatExpr(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.ForExpr:
		return idx.traceForExpr(modAddr, e, tail)
	case *hclsyntax.IndexExpr:
		return idx.traceIndexExpr(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.ObjectConsExpr:
		return idx.traceObjectCons(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.TupleConsExpr:
		return idx.traceTupleCons(modAddr, e, tail, evalCtx, visited, depth)
	case *hclsyntax.TemplateExpr, *hclsyntax.TemplateWrapExpr:
		return idx.traceTemplateExpr(modAddr, e, tail, evalCtx, visited, depth)
	default:
		if exprHasReferenceVars(expr) {
			return nil, true
		}
		return nil, false
	}
}

func (idx *rootRefIndex) traceForExpr(
	modAddr string,
	e *hclsyntax.ForExpr,
	tail hcl.Traversal,
) ([]string, bool) {
	if len(tail) > 0 || e.CondExpr != nil {
		return nil, true
	}
	valTrav, ok := e.ValExpr.(*hclsyntax.ScopeTraversalExpr)
	if !ok || len(valTrav.Traversal) < 2 || valTrav.Traversal.RootName() != e.ValVar {
		return nil, true
	}
	attrStep, ok := valTrav.Traversal[1].(hcl.TraverseAttr)
	if !ok || !IsResourceIdentityAttr(attrStep.Name) {
		return nil, true
	}
	if collTrav, ok := e.CollExpr.(*hclsyntax.ScopeTraversalExpr); ok {
		if blockKey, ok := forExprCollBlockKey(collTrav.Traversal); ok {
			if cands := idx.byModuleBlock[modAddr][blockKey]; len(cands) > 0 {
				if !IsResourceIdentityAttrForType(ScopedResourceType(cands[0].res), attrStep.Name) {
					return nil, true
				}
				ids := make([]string, 0, len(cands))
				for _, c := range cands {
					ids = append(ids, c.id)
				}
				return ids, hasAnyUnknownInstanceKey(cands)
			}
		}
	}
	// Do not trace the whole collection when field selection (`val.attr`) cannot
	// be tied to a known resource block; unrelated fields in the collection could
	// otherwise produce false confirmed edges.
	return nil, true
}

func forExprCollBlockKey(trav hcl.Traversal) (string, bool) {
	if len(trav) == 2 {
		if a1, ok := trav[1].(hcl.TraverseAttr); ok && trav.RootName() != tfaddress.KindData {
			return tfaddress.KindResource + "." + trav.RootName() + "." + a1.Name, true
		}
	}
	if len(trav) == 3 && trav.RootName() == tfaddress.KindData {
		a1, ok1 := trav[1].(hcl.TraverseAttr)
		a2, ok2 := trav[2].(hcl.TraverseAttr)
		if ok1 && ok2 {
			return tfaddress.KindData + "." + a1.Name + "." + a2.Name, true
		}
	}
	return "", false
}

func (idx *rootRefIndex) traceSplatExpr(
	modAddr string,
	e *hclsyntax.SplatExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		// An outer selector after a splat (e.g. `(aws_security_group.g[*].id)[0]`)
		// narrows the splat result; mark open rather than confirming every instance.
		return nil, true
	}
	var splatTail hcl.Traversal
	switch each := e.Each.(type) {
	case *hclsyntax.RelativeTraversalExpr:
		splatTail = append(hcl.Traversal{hcl.TraverseSplat{}}, each.Traversal...)
	case *hclsyntax.AnonSymbolExpr:
		splatTail = hcl.Traversal{hcl.TraverseSplat{}}
	default:
		// Complex each expressions (e.g. `g[*].tags[var.key]`) cannot be
		// proven statically; mark open rather than confirming every instance.
		return nil, true
	}
	return idx.traceExpr(modAddr, e.Source, splatTail, evalCtx, visited, depth+1)
}

func (idx *rootRefIndex) traceTemplateExpr(
	modAddr string,
	expr hclsyntax.Expression,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if wrap, ok := expr.(*hclsyntax.TemplateWrapExpr); ok {
		return idx.traceExpr(modAddr, wrap.Wrapped, tail, evalCtx, visited, depth+1)
	}
	if tmpl, ok := expr.(*hclsyntax.TemplateExpr); ok && len(tmpl.Parts) == 1 {
		return idx.traceExpr(modAddr, tmpl.Parts[0], tail, evalCtx, visited, depth+1)
	}
	if exprHasReferenceVars(expr) {
		return nil, true
	}
	return nil, false
}

func appendTraversal(head, tail hcl.Traversal) hcl.Traversal {
	if len(tail) == 0 {
		return head
	}
	out := make(hcl.Traversal, 0, len(head)+len(tail))
	out = append(out, head...)
	out = append(out, tail...)
	return out
}

func exprHasReferenceVars(expr hclsyntax.Expression) bool {
	if expr == nil {
		return false
	}
	for _, trav := range expr.Variables() {
		switch trav.RootName() {
		case rootPath, rootTerraform, metaArgCount, scopedRootSelf:
			continue
		default:
			return true
		}
	}
	return false
}

func (idx *rootRefIndex) traceConditional(
	modAddr string,
	e *hclsyntax.ConditionalExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if evalCtx != nil {
		if condVal, diags := e.Condition.Value(evalCtx); !diags.HasErrors() && condVal != cty.NilVal {
			condVal, _ = condVal.UnmarkDeep()
			if condVal.IsKnown() && !condVal.IsNull() && condVal.Type() == cty.Bool {
				if condVal.True() {
					return idx.traceExpr(modAddr, e.TrueResult, tail, evalCtx, visited, depth+1)
				}
				return idx.traceExpr(modAddr, e.FalseResult, tail, evalCtx, visited, depth+1)
			}
		}
	}
	return nil, exprHasReferenceVars(e.TrueResult) || exprHasReferenceVars(e.FalseResult)
}

func (idx *rootRefIndex) traceIndexExpr(
	modAddr string,
	e *hclsyntax.IndexExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if evalCtx != nil {
		if keyVal, diags := e.Key.Value(evalCtx); !diags.HasErrors() && keyVal != cty.NilVal {
			keyVal, _ = keyVal.UnmarkDeep()
			if keyVal.IsKnown() && !keyVal.IsNull() {
				step := hcl.TraverseIndex{Key: keyVal}
				combined := make(hcl.Traversal, 0, 1+len(tail))
				combined = append(combined, step)
				combined = append(combined, tail...)
				return idx.traceExpr(modAddr, e.Collection, combined, evalCtx, visited, depth+1)
			}
		}
	}
	return nil, true
}

func (idx *rootRefIndex) traceObjectCons(
	modAddr string,
	e *hclsyntax.ObjectConsExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		if selected, ok := selectSingleStep(e, tail[0], evalCtx); ok {
			return idx.traceExpr(modAddr, selected, tail[1:], evalCtx, visited, depth+1)
		}
		return nil, true
	}
	// No selector tail (e.g. `output "net" { value = { sg = aws_security_group.g.id } }`):
	// trace surviving (last-write-wins) static-key entries plus any dynamic-key entries.
	lastIdx := make(map[string]int, len(e.Items))
	itemKeys := make([]string, len(e.Items))
	itemStatic := make([]bool, len(e.Items))
	for i, item := range e.Items {
		if kStr, ok := objectConsKeyString(item.KeyExpr, evalCtx); ok {
			itemKeys[i] = kStr
			itemStatic[i] = true
			lastIdx[kStr] = i
		}
	}
	var all []string
	anyOpen := false
	for i, item := range e.Items {
		if itemStatic[i] && lastIdx[itemKeys[i]] != i {
			continue
		}
		t, o := idx.traceExpr(modAddr, item.ValueExpr, nil, evalCtx, visited, depth+1)
		for _, id := range t {
			if !slices.Contains(all, id) {
				all = append(all, id)
			}
		}
		if o {
			anyOpen = true
		}
	}
	return all, anyOpen
}

func (idx *rootRefIndex) traceTupleCons(
	modAddr string,
	e *hclsyntax.TupleConsExpr,
	tail hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(tail) > 0 {
		if selected, ok := selectSingleStep(e, tail[0], evalCtx); ok {
			return idx.traceExpr(modAddr, selected, tail[1:], evalCtx, visited, depth+1)
		}
		return nil, true
	}
	var all []string
	anyOpen := false
	for _, elem := range e.Exprs {
		t, o := idx.traceExpr(modAddr, elem, nil, evalCtx, visited, depth+1)
		for _, id := range t {
			if !slices.Contains(all, id) {
				all = append(all, id)
			}
		}
		if o {
			anyOpen = true
		}
	}
	return all, anyOpen
}

func (idx *rootRefIndex) traceTraversal(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(trav) < 2 {
		return nil, false
	}
	switch trav.RootName() {
	case tfaddress.KindLocal:
		return idx.traceLocalRef(modAddr, trav, evalCtx, visited, depth)
	case rootVar:
		return idx.traceVarRef(modAddr, trav, visited, depth)
	case tfaddress.KindModule:
		return idx.traceModuleOutputRef(modAddr, trav, visited, depth)
	case tfaddress.KindData:
		return idx.traceBlockRef(modAddr, tfaddress.KindData, trav[1:], visited, depth)
	case rootEach:
		return idx.traceEachRef(modAddr, trav, evalCtx, visited, depth)
	case rootPath, rootTerraform, metaArgCount, scopedRootSelf:
		return nil, false
	default:
		return idx.traceBlockRef(modAddr, tfaddress.KindResource, trav, visited, depth)
	}
}

const scopedAttrValue = "value"

func (idx *rootRefIndex) rebindForEach(r *ResolvedResource) func() {
	prevExpr := idx.curForEachExpr
	prevKey := idx.curInstanceKey
	prevMod := idx.curForEachModAddr
	if r != nil && r.scopeBody() != nil {
		if feAttr := r.scopeBody().Attributes[metaArgForEach]; feAttr != nil {
			idx.curForEachExpr = feAttr.Expr
			idx.curInstanceKey = r.InstanceKey
			idx.curForEachModAddr = r.ModuleAddress
		} else {
			idx.curForEachExpr = nil
			idx.curInstanceKey = cty.NilVal
			idx.curForEachModAddr = ""
		}
	} else {
		idx.curForEachExpr = nil
		idx.curInstanceKey = cty.NilVal
		idx.curForEachModAddr = ""
	}
	return func() {
		idx.curForEachExpr = prevExpr
		idx.curInstanceKey = prevKey
		idx.curForEachModAddr = prevMod
	}
}

func (idx *rootRefIndex) traceEachRef(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if idx.curForEachExpr == nil || modAddr != idx.curForEachModAddr || len(trav) < 2 {
		return nil, true
	}
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok || attr.Name != scopedAttrValue {
		return nil, true
	}
	if idx.curInstanceKey == cty.NilVal || idx.curInstanceKey.IsNull() || !idx.curInstanceKey.IsKnown() {
		return nil, true
	}
	key := modAddr + "::each.value"
	if visited[key] {
		return nil, true
	}
	visited[key] = true
	defer delete(visited, key)
	tail := append(hcl.Traversal{hcl.TraverseIndex{Key: idx.curInstanceKey}}, trav[2:]...)
	targets, open := idx.traceExpr(modAddr, idx.curForEachExpr, tail, evalCtx, visited, depth+1)
	if len(targets) > 0 && !open {
		return targets, false
	}
	return nil, true
}

func (idx *rootRefIndex) traceLocalRef(
	modAddr string,
	trav hcl.Traversal,
	evalCtx *hcl.EvalContext,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	restore := idx.rebindForEach(nil)
	defer restore()
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	key := modAddr + "::local." + attr.Name
	if visited[key] {
		return nil, true
	}
	scope := idx.scopeByModule[modAddr]
	if scope == nil || scope.Locals == nil {
		return nil, true
	}
	localExpr, exists := scope.Locals[attr.Name]
	if !exists {
		return nil, true
	}
	visited[key] = true
	defer delete(visited, key)
	localCtx := scopeEvalContext(scope)
	if localCtx == nil {
		localCtx = evalCtx
	}
	return idx.traceExpr(modAddr, localExpr, trav[2:], localCtx, visited, depth+1)
}

func selectSingleStep(expr hclsyntax.Expression, step hcl.Traverser, evalCtx *hcl.EvalContext) (hclsyntax.Expression, bool) {
	if p, ok := expr.(*hclsyntax.ParenthesesExpr); ok {
		return selectSingleStep(p.Expression, step, evalCtx)
	}
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		wantKey, ok := traversalStringKey(step)
		if !ok {
			return nil, false
		}
		return selectObjectItem(e, wantKey, evalCtx)
	case *hclsyntax.TupleConsExpr:
		wantIdx, ok := traversalIntKey(step)
		if !ok || wantIdx < 0 || wantIdx >= len(e.Exprs) {
			return nil, false
		}
		return e.Exprs[wantIdx], true
	}
	return nil, false
}

func selectObjectItem(e *hclsyntax.ObjectConsExpr, wantKey string, evalCtx *hcl.EvalContext) (hclsyntax.Expression, bool) {
	var matched hclsyntax.Expression
	for _, item := range e.Items {
		kStr, ok := objectConsKeyString(item.KeyExpr, evalCtx)
		if !ok {
			// An unresolved key may shadow an earlier entry; bail out conservatively.
			return nil, false
		}
		if kStr == wantKey {
			// HCL evaluates duplicate object keys last-write-wins.
			matched = item.ValueExpr
		}
	}
	return matched, matched != nil
}

func objectConsKeyString(keyExpr hclsyntax.Expression, evalCtx *hcl.EvalContext) (string, bool) {
	if kw := hcl.ExprAsKeyword(keyExpr); kw != "" {
		return kw, true
	}
	if okw, ok := keyExpr.(*hclsyntax.ObjectConsKeyExpr); ok {
		keyExpr = okw.Wrapped
	}
	if evalCtx != nil {
		if v, diags := keyExpr.Value(evalCtx); !diags.HasErrors() && v != cty.NilVal {
			v, _ = v.UnmarkDeep()
			if v.IsKnown() && !v.IsNull() && v.Type() == cty.String {
				return v.AsString(), true
			}
		}
	}
	if lit, ok := keyExpr.(*hclsyntax.LiteralValueExpr); ok && lit.Val.IsKnown() && lit.Val.Type() == cty.String {
		return lit.Val.AsString(), true
	}
	return "", false
}

func traversalStringKey(step hcl.Traverser) (string, bool) {
	switch s := step.(type) {
	case hcl.TraverseAttr:
		return s.Name, true
	case hcl.TraverseIndex:
		k, _ := s.Key.UnmarkDeep()
		if k.IsKnown() && !k.IsNull() && k.Type() == cty.String {
			return k.AsString(), true
		}
	}
	return "", false
}

func traversalIntKey(step hcl.Traverser) (int, bool) {
	idxStep, ok := step.(hcl.TraverseIndex)
	if !ok {
		return 0, false
	}
	k, _ := idxStep.Key.UnmarkDeep()
	if !k.IsKnown() || k.IsNull() || k.Type() != cty.Number {
		return 0, false
	}
	bf := k.AsBigFloat()
	if !bf.IsInt() {
		return 0, false
	}
	i64, _ := bf.Int64()
	return int(i64), true
}

func (idx *rootRefIndex) varHasKnownValue(modAddr, name string, tail hcl.Traversal) bool {
	scope := idx.scopeByModule[modAddr]
	if scope == nil || scope.Var == cty.NilVal {
		return false
	}
	vars, _ := scope.Var.UnmarkDeep()
	if !vars.IsKnown() || vars.IsNull() || !vars.Type().IsObjectType() || !vars.Type().HasAttribute(name) {
		return false
	}
	v := stepCtyTraversal(vars.GetAttr(name), tail)
	v, _ = v.UnmarkDeep()
	return v.IsKnown()
}

func (idx *rootRefIndex) traceVarRef(
	modAddr string,
	trav hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	restore := idx.rebindForEach(nil)
	defer restore()
	attr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	if modAddr == "" {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	key := modAddr + "::var." + attr.Name
	if visited[key] {
		return nil, true
	}
	callSite, hasCall := idx.callSiteByChild[modAddr]
	if !hasCall || callSite.Body == nil {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	argAttr := callSite.Body.Attributes[attr.Name]
	if argAttr == nil {
		return nil, !idx.varHasKnownValue(modAddr, attr.Name, trav[2:])
	}
	visited[key] = true
	defer delete(visited, key)
	parentAddr := idx.parentByModule[modAddr]
	parentCtx := scopeEvalContext(idx.scopeByModule[parentAddr])
	if parentCtx != nil && len(callSite.Iteration) > 0 {
		child := parentCtx.NewChild()
		child.Variables = callSite.Iteration
		parentCtx = child
	}
	return idx.traceExpr(parentAddr, argAttr.Expr, trav[2:], parentCtx, visited, depth+1)
}

func (idx *rootRefIndex) traceModuleOutputRef(
	modAddr string,
	trav hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(trav) < 3 {
		return nil, true
	}
	modAttr, ok := trav[1].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	records := idx.childrenByParentLabel[modAddr][modAttr.Name]
	if len(records) == 0 {
		if outID := externalModuleOutputID(modAddr, modAttr.Name, trav[2:]); outID != "" {
			return []string{outID}, true
		}
		return nil, true
	}

	var matchedAddr string
	outStepIdx := 2
	if idxStep, isIndexed := trav[2].(hcl.TraverseIndex); isIndexed {
		outStepIdx = 3
		matchedAddr = matchChildByKey(records, idxStep.Key)
	} else if len(records) == 1 && records[0].callSite.InstanceKey == cty.NilVal {
		matchedAddr = records[0].childAddr
	}
	if matchedAddr == "" || len(trav) <= outStepIdx {
		return nil, true
	}
	outAttr, ok := trav[outStepIdx].(hcl.TraverseAttr)
	if !ok {
		return nil, true
	}
	key := matchedAddr + "::output." + outAttr.Name
	if visited[key] {
		return nil, true
	}
	outExpr := idx.findModuleOutputExpr(matchedAddr, outAttr.Name)
	if outExpr == nil {
		return []string{tfaddress.Instance(matchedAddr, tfaddress.Block{Kind: tfaddress.KindOutput, Name: outAttr.Name}, "")}, true
	}
	visited[key] = true
	defer delete(visited, key)
	childCtx := scopeEvalContext(idx.scopeByModule[matchedAddr])
	return idx.traceExpr(matchedAddr, outExpr, trav[outStepIdx+1:], childCtx, visited, depth+1)
}

func externalModuleOutputID(modAddr, callName string, rest hcl.Traversal) string {
	if len(rest) == 0 {
		return ""
	}
	outIdx := 0
	key := cty.NilVal
	if idxStep, isIndexed := rest[0].(hcl.TraverseIndex); isIndexed {
		key = idxStep.Key
		outIdx = 1
	}
	if len(rest) <= outIdx {
		return ""
	}
	outAttr, ok := rest[outIdx].(hcl.TraverseAttr)
	if !ok || outAttr.Name == "" {
		return ""
	}
	suffix := ""
	if key != cty.NilVal && key.IsKnown() {
		suffix = tfaddress.InstanceSuffix(key)
	}
	childAddr := tfaddress.Instance(modAddr, tfaddress.Block{Kind: tfaddress.KindModule, Name: callName}, suffix)
	return tfaddress.Instance(childAddr, tfaddress.Block{Kind: tfaddress.KindOutput, Name: outAttr.Name}, "")
}

func matchChildByKey(records []childCallRecord, keyVal cty.Value) string {
	keyVal, _ = keyVal.UnmarkDeep()
	if !keyVal.IsKnown() || keyVal.IsNull() {
		return ""
	}
	for i := range records {
		rec := &records[i]
		if rec.callSite.InstanceKey == cty.NilVal || !rec.callSite.InstanceKey.IsKnown() {
			continue
		}
		if rec.callSite.InstanceKey.RawEquals(keyVal) {
			return rec.childAddr
		}
	}
	return ""
}

func (idx *rootRefIndex) findModuleOutputExpr(modAddr, outputName string) hclsyntax.Expression {
	scope := idx.scopeByModule[modAddr]
	if scope == nil {
		return nil
	}
	// Prefer effective (override-resolved) outputs collected by parseDir.
	if expr, ok := scope.Outputs[outputName]; ok {
		return expr
	}
	// Fallback for synthetic test scopes: walk Bodies keeping the last match.
	var found hclsyntax.Expression
	for _, body := range scope.Bodies {
		for _, block := range body.Blocks {
			if block.Type == tfaddress.KindOutput && len(block.Labels) == 1 && block.Labels[0] == outputName {
				if valAttr, ok := block.Body.Attributes["value"]; ok {
					found = valAttr.Expr
				}
			}
		}
	}
	return found
}

func (idx *rootRefIndex) traceBlockRef(
	modAddr, kind string,
	steps hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	if len(steps) < 2 {
		return nil, false
	}
	typeName := traversalStepName(steps[0])
	baseName := traversalStepName(steps[1])
	if typeName == "" || baseName == "" {
		return nil, false
	}
	candidates := idx.byModuleBlock[modAddr][kind+"."+typeName+"."+baseName]
	if len(candidates) == 0 {
		// Direct block reference `type.label` whose target is absent from this
		// module (e.g. count = 0 or undeclared) can never resolve to any other
		// resource block in the unit, so do not poison root-wide incomplete.refs.
		return nil, false
	}
	ids, attrStepIdx, open := idx.selectBlockRefCandidates(candidates, steps)
	if open || len(ids) == 0 {
		return ids, open
	}
	// Never resolve a duplicate declaration as an exact target.
	for _, id := range ids {
		if idx.duplicateIDs[id] {
			return nil, true
		}
	}
	if attrStepIdx >= len(steps) {
		return ids, false
	}
	if attrName := traversalStepName(steps[attrStepIdx]); attrName != "" && !IsResourceIdentityAttrForType(typeName, attrName) {
		return idx.traceNonIdentityAttrRef(kind, candidates, ids, steps[attrStepIdx:], visited, depth)
	}
	return ids, false
}

// traceNonIdentityAttrRef resolves a reference through an attribute that does
// not name its block (steps starts at that attribute): through the
// attribute's own expression, to nothing when its value is known, or, for a
// data source, to the data source when the reference ends on an ID.
func (idx *rootRefIndex) traceNonIdentityAttrRef(
	kind string,
	candidates []indexedResource,
	ids []string,
	steps hcl.Traversal,
	visited map[string]bool,
	depth int,
) ([]string, bool) {
	attrName := traversalStepName(steps[0])
	if tracedTargets, tracedOpen, ok := idx.traceTargetAttrExpr(candidates, ids, attrName, steps[1:], visited, depth); ok {
		return tracedTargets, tracedOpen
	}
	if isKnownNonIdentityTargetAttr(candidates, ids, steps) {
		return nil, false
	}
	// A data source looks objects up: an ID read anywhere in its result
	// (`data.x.instance_list[0].vpc_id`) names an object it found.
	if kind == tfaddress.KindData && TraversalEndsInID(steps) {
		return ids, false
	}
	return nil, true
}

const attrID = "id"

// TraversalEndsInID reports whether the last attribute of steps is an ID: `id`,
// `ids` or a name ending in `_id` or `_ids`, followed by nothing but indexes.
func TraversalEndsInID(steps hcl.Traversal) bool {
	for i := len(steps) - 1; i >= 0; i-- {
		switch s := steps[i].(type) {
		case hcl.TraverseIndex, hcl.TraverseSplat:
			continue
		case hcl.TraverseAttr:
			return s.Name == attrID || s.Name == attrID+"s" || strings.HasSuffix(s.Name, "_"+attrID) || strings.HasSuffix(s.Name, "_"+attrID+"s")
		default:
			return false
		}
	}
	return false
}

func (idx *rootRefIndex) traceTargetAttrExpr(
	candidates []indexedResource,
	matchedIDs []string,
	attrName string,
	tail hcl.Traversal,
	visited map[string]bool,
	depth int,
) (targets []string, open, ok bool) {
	if depth > maxRefTraceDepth {
		return nil, true, true
	}
	idSet := make(map[string]bool, len(matchedIDs))
	for _, id := range matchedIDs {
		idSet[id] = true
	}
	var allTargets []string
	anyOpen := false
	matched := 0
	for _, c := range candidates {
		if !idSet[c.id] || c.res == nil {
			continue
		}
		matched++
		if c.res.scopeBody() == nil {
			return nil, false, false
		}
		attr, exists := c.res.scopeBody().Attributes[attrName]
		if !exists || attr == nil {
			return nil, false, false
		}
		key := c.id + "::attr." + attrName
		if visited[key] {
			return nil, true, true
		}
		visited[key] = true
		restore := idx.rebindForEach(c.res)
		subTargets, subOpen := idx.traceExpr(c.res.ModuleAddress, attr.Expr, tail, scopedEvalContext(c.res), visited, depth+1)
		restore()
		delete(visited, key)
		for _, t := range subTargets {
			if !slices.Contains(allTargets, t) {
				allTargets = append(allTargets, t)
			}
		}
		if subOpen {
			anyOpen = true
		}
	}
	if matched == 0 {
		return nil, false, false
	}
	return allTargets, anyOpen, true
}

func (idx *rootRefIndex) selectBlockRefCandidates(
	candidates []indexedResource,
	steps hcl.Traversal,
) (ids []string, attrStepIdx int, open bool) {
	if len(steps) >= 3 {
		switch step := steps[2].(type) {
		case hcl.TraverseIndex:
			matched, isOpen := idx.matchIndexedResource(candidates, step.Key)
			return matched, 3, isOpen
		case hcl.TraverseSplat:
			matched, isOpen := idx.collectExactCandidates(candidates)
			return matched, 3, isOpen
		}
	}
	if len(candidates) == 1 && candidates[0].res.InstanceKey == cty.NilVal {
		return []string{candidates[0].id}, 2, false
	}
	return nil, 2, true
}

const awsIAMPolicyDocType = "aws_iam_policy_document"

var resourceIdentityAttrByType = map[string][]string{
	scopedAttrBucket:              {"aws_s3_bucket", "google_storage_bucket"},
	"key_id":                      {"aws_kms_key", "aws_kms_alias"},
	"cluster_identifier":          {"aws_rds_cluster", "aws_redshift_cluster", "aws_docdb_cluster", "aws_neptune_cluster"},
	"topic_arn":                   {"aws_sns_topic"},
	"queue_url":                   {"aws_sqs_queue"},
	"stream_arn":                  {"aws_kinesis_stream"},
	scopedAttrPolicyData:          {"google_iam_policy"},
	"json":                        {awsIAMPolicyDocType},
	"minified_json":               {awsIAMPolicyDocType},
	"role_definition_resource_id": {"azurerm_role_definition"},
	"zone_id":                     {"aws_route53_zone"},
	"account_id":                  {"aws_caller_identity"},
	// Entra ID objects a role assignment's principal_id names.
	"object_id": {"azuread_user", "azuread_group", "azuread_service_principal"},
	"user_id":   {"azuread_invitation"},
}

// IsResourceIdentityAttrForType reports whether attr is a self-identity
// attribute of resourceType (as opposed to a foreign-key attribute like
// `aws_subnet.vpc_id` / `aws_s3_bucket_logging.bucket` or a user map like
// `tags`).
func IsResourceIdentityAttrForType(resourceType, attr string) bool {
	baseType := strings.TrimPrefix(resourceType, tfaddress.KindData+".")
	if baseType == awsCloudWatchLogMetricFilterTy && attr == scopedAttrARN {
		// aws_cloudwatch_log_metric_filter exposes id/name, not an ARN.
		return false
	}
	if IsResourceIdentityAttr(attr) {
		return true
	}
	return slices.Contains(resourceIdentityAttrByType[attr], baseType)
}

// IsResourceIdentityAttr reports whether name is a universal Terraform
// resource self-identity attribute (never a foreign key to a different
// resource).
func IsResourceIdentityAttr(name string) bool {
	switch name {
	case "id", scopedAttrARN, scopedAttrName, "bucket_domain_name", "bucket_regional_domain_name",
		"self_link", "unique_id", "uri", "url", "dns_name", "endpoint", "fqdn",
		"hostname", "domain_name":
		return true
	default:
		return false
	}
}

func isKnownNonIdentityTargetAttr(candidates []indexedResource, matchedIDs []string, tail hcl.Traversal) bool {
	if len(tail) == 0 {
		return false
	}
	attrName := traversalStepName(tail[0])
	if attrName == "" {
		return false
	}
	idSet := make(map[string]bool, len(matchedIDs))
	for _, id := range matchedIDs {
		idSet[id] = true
	}
	for _, c := range candidates {
		if !idSet[c.id] || c.res == nil {
			continue
		}
		v, ok := c.res.scopeAttributes()[attrName]
		if !ok {
			return false
		}
		if len(tail) > 1 {
			v = stepCtyTraversal(v, tail[1:])
		}
		v, _ = v.UnmarkDeep()
		if !v.IsKnown() || v.IsNull() {
			return false
		}
	}
	return true
}

func stepCtyTraversal(v cty.Value, steps hcl.Traversal) cty.Value {
	cur := v
	for _, step := range steps {
		cur, _ = cur.UnmarkDeep()
		if !cur.IsKnown() || cur.IsNull() {
			return cty.DynamicVal
		}
		switch s := step.(type) {
		case hcl.TraverseAttr:
			if cur.Type().IsObjectType() && cur.Type().HasAttribute(s.Name) {
				cur = cur.GetAttr(s.Name)
			} else if cur.Type().IsMapType() && cur.HasIndex(cty.StringVal(s.Name)).True() {
				cur = cur.Index(cty.StringVal(s.Name))
			} else {
				return cty.DynamicVal
			}
		case hcl.TraverseIndex:
			cur = stepCtyIndex(cur, s.Key)
		default:
			return cty.DynamicVal
		}
	}
	return cur
}

func stepCtyIndex(cur, key cty.Value) cty.Value {
	if cur.Type().IsObjectType() {
		if key.Type() == cty.String && cur.Type().HasAttribute(key.AsString()) {
			return cur.GetAttr(key.AsString())
		}
		return cty.DynamicVal
	}
	if (cur.Type().IsMapType() || cur.Type().IsListType() || cur.Type().IsTupleType()) && cur.HasIndex(key).True() {
		return cur.Index(key)
	}
	return cty.DynamicVal
}

func (idx *rootRefIndex) matchIndexedResource(candidates []indexedResource, keyVal cty.Value) ([]string, bool) {
	keyVal, _ = keyVal.UnmarkDeep()
	if !keyVal.IsKnown() || keyVal.IsNull() {
		return nil, true
	}
	var out []string
	for _, c := range candidates {
		if c.res.InstanceKey == cty.NilVal || !c.res.InstanceKey.IsKnown() {
			return nil, true
		}
		if c.res.InstanceKey.RawEquals(keyVal) {
			out = append(out, c.id)
		}
	}
	if len(out) == 0 {
		return nil, true
	}
	return out, false
}

func (idx *rootRefIndex) collectExactCandidates(candidates []indexedResource) ([]string, bool) {
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c.res.InstanceKey != cty.NilVal && !c.res.InstanceKey.IsKnown() {
			return nil, true
		}
		out = append(out, c.id)
	}
	return out, false
}

func scopeEvalContext(scope *ModuleScope) *hcl.EvalContext {
	if scope == nil {
		return nil
	}
	return scope.evalCtx
}

func traversalStepName(step hcl.Traverser) string {
	switch s := step.(type) {
	case hcl.TraverseRoot:
		return s.Name
	case hcl.TraverseAttr:
		return s.Name
	default:
		return ""
	}
}
