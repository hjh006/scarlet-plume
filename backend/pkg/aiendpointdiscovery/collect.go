package aiendpointdiscovery

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const maxProcesses = 32768
const maxSkillFolders = 512
const maxMarkerEntries = 256
const maxMarkerBytes = 64 << 10

// Collect inspects the current process namespace and the fixed Skill roots
// below one local user home. An empty home uses the current user's home.
func Collect(home string) Report {
	return collect(home, false)
}

// CollectWithSkillFingerprints also reads authorized bounded markers locally.
func CollectWithSkillFingerprints(home string) Report {
	return collect(home, true)
}

func collect(home string, fingerprints bool) Report {
	report := Report{
		OS: "other", Tools: []string{}, Skills: []Skill{}, SkillScans: []SkillScan{},
	}
	switch runtime.GOOS {
	case "windows", "darwin", "linux":
		report.OS = runtime.GOOS
	}
	seen := make(map[string]bool)
	report.ProcessScan = nativeProcessNames(func(name string) {
		if id := toolForExecutable(report.OS, name); id != "" {
			seen[id] = true
		}
	})
	for id := range seen {
		report.Tools = append(report.Tools, id)
	}
	slices.Sort(report.Tools)

	if home == "" {
		home, _ = os.UserHomeDir()
	}
	var root *os.Root
	if filepath.IsAbs(home) {
		root = openHome(filepath.Clean(home))
	}
	if root != nil {
		defer root.Close()
	}
	for _, known := range skillRoots {
		status := Unavailable
		if root != nil {
			var skills []Skill
			skills, status = scanSkillRoot(root, known.runtime, known.components, MaxSkills-len(report.Skills), fingerprints)
			for _, skill := range skills {
				report.Skills = append(report.Skills, skill)
			}
		}
		report.SkillScans = append(report.SkillScans, SkillScan{Runtime: known.runtime, Status: status})
	}
	return report
}

func toolForExecutable(platform, name string) string {
	switch platform {
	case "windows":
		for index := range len(name) {
			if name[index] >= 0x80 {
				return ""
			}
		}
		name = strings.ToLower(name)
		if !strings.HasSuffix(name, ".exe") {
			return ""
		}
		name = strings.TrimSuffix(name, ".exe")
	case "darwin":
		// Darwin's short process name is bounded. These supported names all
		// fit below the truncation length, including the desktop spellings.
		switch name {
		case "Codex", "Claude", "Cursor", "Windsurf", "OpenCode", "Gemini", "OpenClaw":
			name = strings.ToLower(name)
		}
	case "linux":
	default:
		return ""
	}
	if ToolName(name) == "" {
		return ""
	}
	return name
}

var errRedirected = errors.New("AI discovery directory is redirected or changed")

func openHome(path string) *os.Root {
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || redirectedEntry(before) {
		return nil
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		root.Close()
		return nil
	}
	return root
}

func openPlainDirectory(parent *os.Root, name string) (*os.Root, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || redirectedEntry(before) {
		return nil, errRedirected
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	after, err := child.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		child.Close()
		return nil, errRedirected
	}
	return child, nil
}

func directoryEntries(root *os.Root, limit int) ([]os.DirEntry, bool, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, false, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit + 1)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	if len(entries) > limit {
		return entries[:limit], true, err
	}
	return entries, false, err
}

func scanSkillRoot(home *os.Root, runtime string, components []string, remaining int, fingerprints bool) ([]Skill, string) {
	root := home
	for _, component := range components {
		next, err := openPlainDirectory(root, component)
		if root != home {
			root.Close()
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, Complete
		}
		if err != nil {
			return nil, Unavailable
		}
		root = next
	}
	defer root.Close()

	entries, limited, err := directoryEntries(root, maxSkillFolders)
	if err != nil && len(entries) == 0 {
		return nil, Unavailable
	}
	status := Complete
	if limited || err != nil {
		status = Partial
	}
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	skills := []Skill{}
	for _, entry := range entries {
		name := entry.Name()
		if !validSkillName(name) || !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		skill, err := openPlainDirectory(root, name)
		if err != nil {
			status = Partial
			continue
		}
		info, complete := regularSkillMarker(skill)
		if info != nil {
			if len(skills) == remaining {
				skill.Close()
				return skills, Partial
			}
			observation := Skill{Runtime: runtime, Name: name}
			if fingerprints {
				observation.MarkerDigest = markerDigest(skill, info)
				complete = observation.MarkerDigest != ""
			}
			skills = append(skills, observation)
		}
		skill.Close()
		if !complete {
			status = Partial
		}
	}
	return skills, status
}

func regularSkillMarker(root *os.Root) (os.FileInfo, bool) {
	info, err := root.Lstat("SKILL.md")
	if err != nil {
		return nil, errors.Is(err, os.ErrNotExist)
	}
	if redirectedEntry(info) {
		return nil, false
	}
	if !info.Mode().IsRegular() {
		return nil, true
	}
	// Case-insensitive filesystems can resolve a differently cased
	// filename to this lookup, so confirm the directory entry spelling.
	entries, limited, err := directoryEntries(root, maxMarkerEntries)
	for _, entry := range entries {
		if entry.Name() == "SKILL.md" {
			current, err := root.Lstat("SKILL.md")
			if err == nil && !redirectedEntry(current) && current.Mode().IsRegular() && os.SameFile(info, current) {
				return current, true
			}
			return nil, false
		}
	}
	return nil, !limited && err == nil
}

func markerDigest(root *os.Root, expected os.FileInfo) string {
	if expected.Size() > maxMarkerBytes {
		return ""
	}
	file, err := root.OpenFile("SKILL.md", markerOpenFlags, 0)
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(expected, info) ||
		expected.Mode() != info.Mode() || expected.Size() != info.Size() || !expected.ModTime().Equal(info.ModTime()) {
		return ""
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(file, maxMarkerBytes+1))
	if err != nil || n > maxMarkerBytes || n != info.Size() {
		return ""
	}
	current, err := root.Lstat("SKILL.md")
	if err != nil || redirectedEntry(current) || !os.SameFile(info, current) || current.Mode() != info.Mode() ||
		current.Size() != n || !current.ModTime().Equal(info.ModTime()) {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))
}
