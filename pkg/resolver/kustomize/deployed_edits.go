package kustomize

import (
	"encoding/json"
	"strings"

	"sigs.k8s.io/kustomize/api/types"
	"sigs.k8s.io/yaml"
)

// fluxEdits reads what a Flux Kustomization spec changes in the kustomization
// it builds. Fields that decide when and how the result is applied (interval,
// prune, healthChecks, ...) do not change what is built and are ignored; so
// are postBuild substitutions, which fill variables in the output, not its
// structure. It reports false when a field it translates is malformed.
func fluxEdits(spec map[string]interface{}) (Edits, bool) {
	var e Edits
	e.NamePrefix, _ = spec["namePrefix"].(string)
	e.NameSuffix, _ = spec["nameSuffix"].(string)
	e.Namespace, _ = spec["targetNamespace"].(string)
	e.ignoreMissingComponents, _ = spec["ignoreMissingComponents"].(bool)
	ok := convertField(spec, "images", &e.Images) &&
		convertField(spec, "patches", &e.Patches) &&
		convertField(spec, "components", &e.Components)
	if !ok {
		return Edits{}, false
	}
	var legacyOK bool
	if e.StrategicMergePatches, e.JSON6902Patches, legacyOK = legacyPatches(spec); !legacyOK {
		return Edits{}, false
	}
	if meta, present := spec["commonMetadata"].(map[string]interface{}); present {
		// Flux puts both on the objects' own metadata, never on their templates.
		if !convertField(meta, "labels", &e.LabelsWithoutSelector) ||
			!convertField(meta, "annotations", &e.ObjectAnnotations) {
			return Edits{}, false
		}
	}
	return e, true
}

// legacyPatches reads the older patch fields of a Flux Kustomization as the
// patches they are: a strategic merge patch is inline YAML or an object, a
// JSON 6902 patch a target and a list of operations.
func legacyPatches(spec map[string]interface{}) (merge []types.PatchStrategicMerge, ops []types.Patch, ok bool) {
	items, _ := spec["patchesStrategicMerge"].([]interface{})
	for _, item := range items {
		if text, isText := item.(string); isText {
			merge = append(merge, types.PatchStrategicMerge(text))
			continue
		}
		b, err := yaml.Marshal(item)
		if err != nil {
			return nil, nil, false
		}
		merge = append(merge, types.PatchStrategicMerge(b))
	}
	jsonPatches, _ := spec["patchesJson6902"].([]interface{})
	for _, item := range jsonPatches {
		entry, isMap := item.(map[string]interface{})
		if !isMap {
			return nil, nil, false
		}
		var patch types.Patch
		operations, err := yaml.Marshal(entry["patch"])
		if err != nil || !convertField(entry, "target", &patch.Target) {
			return nil, nil, false
		}
		patch.Patch = string(operations)
		ops = append(ops, patch)
	}
	return merge, ops, true
}

// argoEdits reads the kustomize stanza of an Argo CD source, with the
// override files already laid over it. Fields that only name the Kubernetes
// version or API versions to build for change nothing in the output of a
// plain render and are ignored.
func argoEdits(stanza map[string]interface{}) (Edits, bool) {
	var e Edits
	e.NamePrefix, _ = stanza["namePrefix"].(string)
	e.NameSuffix, _ = stanza["nameSuffix"].(string)
	e.Namespace, _ = stanza["namespace"].(string)
	e.ignoreMissingComponents, _ = stanza["ignoreMissingComponents"].(bool)
	var labels map[string]string
	var images []string
	if !convertField(stanza, "commonLabels", &labels) ||
		!convertField(stanza, "commonAnnotations", &e.CommonAnnotations) ||
		!convertField(stanza, "images", &images) ||
		!convertField(stanza, "replicas", &e.Replicas) ||
		!convertField(stanza, "patches", &e.Patches) ||
		!convertField(stanza, "components", &e.Components) {
		return Edits{}, false
	}
	if without, _ := stanza["labelWithoutSelector"].(bool); without {
		if templates, _ := stanza["labelIncludeTemplates"].(bool); templates {
			e.TemplateLabels = labels
		} else {
			e.LabelsWithoutSelector = labels
		}
	} else {
		e.CommonLabels = labels
	}
	for _, image := range images {
		e.Images = append(e.Images, argoImage(image))
	}
	return e, true
}

// argoImage reads an image setting as `kustomize edit set image` does: either
// name=newName[:tag|@digest], or a full image reference that keeps its name
// and sets its tag or digest.
func argoImage(setting string) types.Image {
	name, replacement, replaces := strings.Cut(setting, "=")
	if !replaces {
		replacement = name
	}
	newName, tag, digest := splitImage(replacement)
	image := types.Image{Name: stripImageTag(name), NewTag: tag, Digest: digest}
	if replaces {
		image.NewName = newName
	}
	return image
}

// splitImage splits an image reference into its name, tag and digest.
func splitImage(ref string) (name, tag, digest string) {
	name = ref
	if at := strings.Index(name, "@"); at >= 0 {
		name, digest = name[:at], name[at+1:]
	}
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name, tag = name[:colon], name[colon+1:]
	}
	return name, tag, digest
}

// stripImageTag returns the name of an image reference.
func stripImageTag(ref string) string {
	name, _, _ := splitImage(ref)
	return name
}

// convertField decodes m[key] into out through JSON, so the fields keep the
// names Kustomize gives them. An absent key is fine; a value that does not fit
// is not.
func convertField(m map[string]interface{}, key string, out interface{}) bool {
	v, present := m[key]
	if !present || v == nil {
		return true
	}
	b, err := json.Marshal(v)
	return err == nil && json.Unmarshal(b, out) == nil
}
