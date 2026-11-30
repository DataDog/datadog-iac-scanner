/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package model

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

func expandCloudFormationForEach(doc map[string]interface{}) {
	resources, parameters := forEachExpansionContext(doc)
	if resources == nil {
		return
	}
	lines, _ := resources["_dd_lines"].(map[string]*LineObject)
	for _, key := range collectForEachKeys(resources) {
		lineKey := "_dd_" + key
		if expandForEachEntry(resources, resources[key], parameters, lines, lines[lineKey]) {
			delete(resources, key)
			delete(lines, lineKey)
		}
	}
}

func forEachExpansionContext(doc map[string]interface{}) (resources, parameters map[string]interface{}) {
	if !hasLanguageExtensionsTransform(doc) {
		return nil, nil
	}
	resourcesRaw, ok := doc["Resources"]
	if !ok {
		return nil, nil
	}
	resources, ok = resourcesRaw.(map[string]interface{})
	if !ok {
		return nil, nil
	}
	parameters, _ = doc["Parameters"].(map[string]interface{})
	return resources, parameters
}

func expandForEachEntry(resources map[string]interface{}, spec interface{}, parameters map[string]interface{},
	lines map[string]*LineObject, source *LineObject,
) bool {
	varName, collection, templateMap, ok := parseForEachSpec(spec, parameters)
	if !ok {
		return false
	}
	for _, item := range collection {
		bindings := map[string]string{varName: item}
		for logicalID, resourceValue := range templateMap {
			resolvedLogicalID := replaceForEachVars(logicalID, bindings)
			value := substituteForEachBindings(resourceValue, bindings)
			// Try each nested directive even if an earlier unresolved
			// iteration occupies the same key.
			if strings.HasPrefix(resolvedLogicalID, "Fn::ForEach::") && expandForEachEntry(resources, value, parameters, lines, source) {
				continue
			}
			if _, exists := resources[resolvedLogicalID]; exists {
				continue
			}
			resources[resolvedLogicalID] = value
			if source != nil {
				// Keep the outer loop's marker for the generated resource span.
				lines["_dd_"+resolvedLogicalID] = source
			}
		}
	}
	return true
}

// CloudFormationResourceLoopLine returns the written loop key line for a
// generated resource in an annotated YAML document.
func CloudFormationResourceLoopLine(doc map[string]interface{}, logicalID string) (int, bool) {
	resources, _ := doc["Resources"].(map[string]interface{})
	lines, _ := resources["_dd_lines"].(map[string]*LineObject)
	marker := lines["_dd_"+logicalID]
	// A generated resource mapping inherits its loop's three argument markers.
	// A written resource mapping has no such array.
	if _, mapping := resources[logicalID].(map[string]interface{}); !mapping || marker == nil || len(marker.Arr) != 3 {
		return 0, false
	}
	return marker.Line, true
}

func parseForEachSpec(
	raw interface{},
	parameters map[string]interface{},
) (varName string, collection []string, templateMap map[string]interface{}, ok bool) {
	// spec is [loopVarName string, collection expr, templateMap]
	spec, ok := raw.([]interface{})
	if !ok || len(spec) != 3 {
		return "", nil, nil, false
	}
	varName, ok = spec[0].(string)
	if !ok || varName == "" {
		return "", nil, nil, false
	}
	collection, ok = resolveForEachCollection(spec[1], parameters)
	if !ok || len(collection) == 0 {
		return "", nil, nil, false
	}
	templateMap, ok = spec[2].(map[string]interface{})
	if !ok {
		return "", nil, nil, false
	}
	return varName, collection, templateMap, true
}

func collectForEachKeys(resources map[string]interface{}) []string {
	keys := []string{}
	for key := range resources {
		if strings.HasPrefix(key, "Fn::ForEach::") {
			keys = append(keys, key)
		}
	}
	return keys
}

// hasLanguageExtensionsTransform reports whether the document declares the
// AWS::LanguageExtensions transform, which is required for Fn::ForEach to be
// valid CloudFormation syntax.
func hasLanguageExtensionsTransform(doc map[string]interface{}) bool {
	const ext = "AWS::LanguageExtensions"
	switch t := doc["Transform"].(type) {
	case string:
		return t == ext
	case []interface{}:
		for _, v := range t {
			if s, ok := v.(string); ok && s == ext {
				return true
			}
		}
	}
	return false
}

func resolveForEachCollection(expr interface{}, parameters map[string]interface{}) ([]string, bool) {
	switch v := expr.(type) {
	case []interface{}:
		return normalizeForEachDefault(v), true
	case map[string]interface{}:
		// The YAML decoder wraps nested sequences in a playbooks map.
		if items, ok := v["playbooks"].([]interface{}); ok && len(v) == 1 {
			return normalizeForEachDefault(items), true
		}
		refName, ok := v["Ref"].(string)
		if !ok || refName == "" {
			return nil, false
		}
		param, ok := parameters[refName].(map[string]interface{})
		if !ok {
			return nil, false
		}
		defaultValue, ok := param["Default"]
		if !ok {
			return nil, false
		}
		return normalizeForEachDefault(defaultValue), true
	default:
		return nil, false
	}
}

func normalizeForEachDefault(v interface{}) []string {
	switch t := v.(type) {
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, item := range t {
			out = append(out, fmt.Sprintf("%v", item))
		}
		return out
	case string:
		parts := strings.Split(t, ",")
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			if trimmed == "" {
				continue
			}
			out = append(out, trimmed)
		}
		return out
	default:
		return []string{fmt.Sprintf("%v", t)}
	}
}

func substituteForEachBindings(v interface{}, bindings map[string]string) interface{} {
	switch t := v.(type) {
	case string:
		return replaceForEachVars(t, bindings)
	case []interface{}:
		out := make([]interface{}, len(t))
		for i := range t {
			out[i] = substituteForEachBindings(t[i], bindings)
		}
		return out
	case map[string]interface{}:
		if ref, ok := t["Ref"].(string); ok && isPureRefNode(t) {
			if resolved, exists := bindings[ref]; exists {
				return resolved
			}
		}
		out := make(map[string]interface{}, len(t))
		for key, val := range t {
			out[replaceForEachVars(key, bindings)] = substituteForEachBindings(val, bindings)
		}
		return out
	case map[string]*LineObject:
		return substituteForEachLineKeys(t, bindings)
	default:
		return v
	}
}

// Substitute the lookup keys while leaving the written source lines intact.
// Metadata can be shared by several expansions of the same template.
func substituteForEachLineKeys(lines map[string]*LineObject, bindings map[string]string) map[string]*LineObject {
	out := make(map[string]*LineObject, len(lines))
	for key, marker := range lines {
		if len(marker.Arr) > 0 {
			array := make([]map[string]*LineObject, len(marker.Arr))
			for i, element := range marker.Arr {
				array[i] = substituteForEachLineKeys(element, bindings)
			}
			marker = &LineObject{Line: marker.Line, Arr: array, Alias: marker.Alias}
		}
		out[replaceForEachVars(key, bindings)] = marker
	}
	return out
}

func isPureRefNode(m map[string]interface{}) bool {
	for k := range m {
		if k != "Ref" && k != "_dd_lines" {
			return false
		}
	}
	return true
}

func replaceForEachVars(template string, bindings map[string]string) string {
	if !strings.Contains(template, "${") && !strings.Contains(template, "&{") {
		return template
	}
	const entriesPerBinding = 4
	replacements := make([]string, 0, entriesPerBinding*len(bindings))
	for _, name := range slices.Sorted(maps.Keys(bindings)) {
		value := bindings[name]
		replacements = append(replacements, "${"+name+"}", value, "&{"+name+"}", value)
	}
	return strings.NewReplacer(replacements...).Replace(template)
}
