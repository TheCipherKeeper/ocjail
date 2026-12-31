package config

import (
	"fmt"
	"path"
	"strings"
)

// parseMounts validates explicit bind mounts: source, target and readonly.

var (
	reservedMountTargets  = map[string]struct{}{"/": {}, "/root": {}, "/root/.config": {}}
	reservedMountPrefixes = []string{
		"/proc",
		"/sys",
		"/dev",
		"/opt/ocjail",
		"/root/.config/ocjail",
		"/root/.config/opencode",
	}
)

func parseMounts(raw any, baseDir string) ([]MountConfig, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := sliceValues(raw)
	if !ok {
		return nil, Errorf("mounts должен быть списком таблиц [[mounts]]")
	}
	result := make([]MountConfig, 0, len(items))
	seenTargets := make(map[string]struct{}, len(items))
	for index, item := range items {
		table, ok := asTable(item)
		if !ok {
			return nil, Errorf("mounts[%d] должен быть таблицей [[mounts]]", index)
		}
		if err := checkKeys(table, []string{"source", "target", "readonly"}, fmt.Sprintf("mounts[%d]", index)); err != nil {
			return nil, err
		}
		sourceRaw, ok := table["source"].(string)
		if !ok || strings.TrimSpace(sourceRaw) == "" || containsControlChar(sourceRaw) {
			return nil, Errorf("mounts[%d].source должен быть путём к каталогу на хосте", index)
		}
		source := resolvePath(strings.TrimSpace(sourceRaw), baseDir)

		targetRaw, ok := table["target"].(string)
		if !ok || !strings.HasPrefix(targetRaw, "/") || strings.HasPrefix(targetRaw, "//") || containsBadTargetChar(targetRaw) {
			return nil, Errorf("mounts[%d].target должен быть абсолютным путём внутри microVM: %q", index, targetRaw)
		}
		if hasParentSegment(targetRaw) {
			return nil, Errorf("mounts[%d].target: недопустимый путь: %q", index, targetRaw)
		}
		target := path.Clean(targetRaw)
		if target == "/" {
			return nil, Errorf("mounts[%d].target: недопустимый путь: %q", index, targetRaw)
		}
		reserved := false
		if _, exists := reservedMountTargets[target]; exists {
			reserved = true
		}
		for _, prefix := range reservedMountPrefixes {
			if target == prefix || strings.HasPrefix(target, prefix+"/") {
				reserved = true
				break
			}
		}
		if reserved {
			return nil, Errorf("mounts[%d].target: зарезервированный путь: %s", index, target)
		}
		if _, exists := seenTargets[target]; exists {
			return nil, Errorf("mounts[%d].target указан дважды: %s", index, target)
		}
		for prevIndex, prev := range result {
			if strings.HasPrefix(target, prev.Target+"/") {
				return nil, Errorf(
					"mounts[%d].target %s вложен в mounts[%d].target %s: вложенные mount-точки не поддерживаются",
					index, target, prevIndex, prev.Target,
				)
			}
			if strings.HasPrefix(prev.Target, target+"/") {
				return nil, Errorf(
					"mounts[%d].target %s вложен в mounts[%d].target %s: вложенные mount-точки не поддерживаются",
					prevIndex, prev.Target, index, target,
				)
			}
		}
		seenTargets[target] = struct{}{}
		readonly := true
		if value, exists := table["readonly"]; exists {
			flag, ok := value.(bool)
			if !ok {
				return nil, Errorf("mounts[%d].readonly должен быть true или false", index)
			}
			readonly = flag
		}
		result = append(result, MountConfig{Source: source, Target: target, Readonly: readonly})
	}
	return result, nil
}

func containsBadTargetChar(s string) bool {
	return containsControlChar(s) || strings.ContainsAny(s, " \\")
}

func hasParentSegment(target string) bool {
	for _, part := range strings.Split(target, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}
