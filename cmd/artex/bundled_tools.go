package main

import (
	"log"
	"os"
	"path/filepath"
	"strings"
)

func logBundledToolsError(err error) {
	log.Printf("[工具] 配置便携工具环境失败: %v", err)
}

// configureBundledTools makes a native all-in-one installation work even when
// artex is started directly instead of through start.sh/start.bat.
func configureBundledTools() {
	executable, err := os.Executable()
	if err != nil {
		logBundledToolsError(err)
		return
	}
	toolsDir := filepath.Join(filepath.Dir(executable), "tools")
	candidates := []string{
		filepath.Join(toolsDir, "zap"),
		filepath.Join(toolsDir, "sqlmap"),
		filepath.Join(toolsDir, "ffuf"),
		filepath.Join(toolsDir, "nuclei"),
		filepath.Join(toolsDir, "postgres", "bin"),
		filepath.Join(toolsDir, "python", "bin"),
		filepath.Join(toolsDir, "python"),
		filepath.Join(toolsDir, "jre", "bin"),
	}
	var existing []string
	for _, dir := range candidates {
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			existing = append(existing, dir)
		}
	}
	if len(existing) == 0 {
		return
	}
	merged := prependExistingDirs(os.Getenv("PATH"), existing)
	if err := os.Setenv("PATH", merged); err != nil {
		logBundledToolsError(err)
	}
	// 便携包自带匹配版本的 JRE，优先于系统里可能过旧的 JAVA_HOME。
	javaHome := filepath.Join(toolsDir, "jre")
	if info, statErr := os.Stat(javaHome); statErr == nil && info.IsDir() {
		if err := os.Setenv("JAVA_HOME", javaHome); err != nil {
			logBundledToolsError(err)
		}
	}
}

func prependExistingDirs(currentPath string, dirs []string) string {
	seen := make(map[string]struct{}, len(dirs)+1)
	parts := make([]string, 0, len(dirs)+1)
	for _, dir := range dirs {
		if _, ok := seen[dir]; !ok {
			seen[dir] = struct{}{}
			parts = append(parts, dir)
		}
	}
	for _, part := range filepath.SplitList(currentPath) {
		if part == "" {
			continue
		}
		if _, ok := seen[part]; ok {
			continue
		}
		seen[part] = struct{}{}
		parts = append(parts, part)
	}
	return strings.Join(parts, string(os.PathListSeparator))
}
