/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package source

import (
	"strings"

	"github.com/DataDog/datadog-iac-scanner/pkg/model"
	"github.com/DataDog/datadog-iac-scanner/pkg/utils"
)

type ruleFilterFields struct {
	id        string
	legacyID  string
	legacyIDs []string
	category  string
	severity  string
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func isWantedPlatform(platform string, wanted []string) bool {
	if strings.EqualFold(platform, common) {
		return true
	}
	if len(wanted) == 0 || wanted[0] == "" {
		return true
	}
	return containsFold(wanted, platform)
}

func isWantedCloudProvider(provider string, hasProvider bool, wanted []string) bool {
	if len(wanted) == 0 || wanted[0] == "" {
		return true
	}
	if !hasProvider {
		return false
	}
	if strings.EqualFold(provider, common) {
		return true
	}
	return containsFold(wanted, provider)
}

func ruleIDsMatchAny(fields *ruleFilterFields, list []string) bool {
	for _, ref := range list {
		if utils.RuleIDMatches(fields.id, fields.legacyID, fields.legacyIDs, ref) {
			return true
		}
	}
	return false
}

func isRuleIncluded(fields *ruleFilterFields, include QueryFilter) bool {
	if len(include.ByIDs) > 0 && !ruleIDsMatchAny(fields, include.ByIDs) {
		return false
	}
	if len(include.ByCategories) > 0 && (fields.category == "" || !containsFold(include.ByCategories, fields.category)) {
		return false
	}
	if len(include.BySeverities) > 0 && (fields.severity == "" || !containsFold(include.BySeverities, fields.severity)) {
		return false
	}
	return true
}

func isRuleExcluded(fields *ruleFilterFields, exclude QueryFilter, bomQueries bool) bool {
	if ruleIDsMatchAny(fields, exclude.ByIDs) {
		return true
	}
	if fields.category != "" && containsFold(exclude.ByCategories, fields.category) {
		return true
	}
	if fields.severity != "" && containsFold(exclude.BySeverities, fields.severity) {
		return true
	}
	return !bomQueries && strings.EqualFold(fields.severity, model.SeverityTrace)
}
