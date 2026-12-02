package aisecurity

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxArtifactArchiveBytes    = 128 << 20
	maxArtifactExpandedSize    = 256 << 20
	MaxManagedSkillMemberBytes = 4 << 20
	skillMarker                = "SKILL.md"
	maxSkillMarkerBytes        = 64 << 10
)

type ArtifactPackageFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type ArtifactPackageEvidence struct {
	Version        string                `json:"version"`
	PackageSHA256  string                `json:"packageSha256"`
	PackageBytes   int64                 `json:"packageBytes"`
	ManifestSHA256 string                `json:"manifestSha256"`
	Files          []ArtifactPackageFile `json:"files"`
}

func readArtifactArchive(source io.Reader) ([]byte, error) {
	if source == nil {
		return nil, errors.New("missing artifact ZIP")
	}
	raw, err := io.ReadAll(io.LimitReader(source, MaxArtifactArchiveBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > MaxArtifactArchiveBytes {
		return nil, errors.New("invalid artifact ZIP size or read failure")
	}
	return raw, nil
}

func InspectArtifactPackage(source io.Reader) (ArtifactPackageEvidence, error) {
	raw, err := readArtifactArchive(source)
	if err != nil {
		return ArtifactPackageEvidence{}, err
	}
	result, _, err := inspectArtifactArchive(raw, "")
	return result, err
}

func artifactFileName(name string) bool {
	if name == "" || len(name) > 1024 || name == "." || name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) || path.Clean(name) != name ||
		strings.ContainsAny(name, "\\:") || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return false
		}
	}
	return true
}

func artifactDataSHA256(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func inspectArtifactArchive(raw []byte, member string) (ArtifactPackageEvidence, map[string][]byte, error) {
	e := ArtifactPackageEvidence{Version: "scarlet-package-evidence-v1", Files: []ArtifactPackageFile{}}
	z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(z.File) == 0 || len(z.File) > 4096 {
		return e, nil, errors.New("invalid ZIP structure or number of entries")
	}
	type namedEntry struct {
		name      string
		directory bool
	}
	seen := make(map[string]namedEntry, len(z.File))
	for _, file := range z.File {
		name := strings.TrimSuffix(file.Name, "/")
		key := strings.ToLower(name)
		if !artifactFileName(name) || seen[key].name != "" {
			return e, nil, errors.New("unsafe or duplicate ZIP entry")
		}
		directory := file.Mode().IsDir()
		if directory != strings.HasSuffix(file.Name, "/") || directory && file.UncompressedSize64 != 0 || !directory && !file.Mode().IsRegular() {
			return e, nil, errors.New("unsupported ZIP entry type")
		}
		seen[key] = namedEntry{name, directory}
	}
	parents := map[string]string{}
	for _, entry := range seen {
		for dir := path.Dir(entry.name); dir != "."; dir = path.Dir(dir) {
			key := strings.ToLower(dir)
			if parent := seen[key]; parent.name != "" && (!parent.directory || parent.name != dir) {
				return e, nil, errors.New("conflicting ZIP paths")
			}
			if other := parents[key]; other != "" && other != dir {
				return e, nil, errors.New("conflicting ZIP directory names")
			}
			parents[key] = dir
		}
	}
	var expanded int64
	contents := map[string][]byte{}
	for _, file := range z.File {
		if file.Mode().IsDir() {
			continue
		}
		if file.UncompressedSize64 > uint64(maxArtifactExpandedSize-expanded) {
			return e, nil, errors.New("ZIP expansion exceeds the limit")
		}
		capture := member != "" && (file.Name == skillMarker || file.Name == member)
		if capture && (file.UncompressedSize64 > MaxManagedSkillMemberBytes || file.Name == skillMarker && file.UncompressedSize64 > maxSkillMarkerBytes) {
			return e, nil, errors.New("managed skill member exceeds its limit")
		}
		r, err := file.Open()
		if err != nil {
			return e, nil, err
		}
		h := sha256.New()
		var data bytes.Buffer
		var writer io.Writer = h
		if capture {
			writer = io.MultiWriter(h, &data)
		}
		count, readErr := io.Copy(writer, io.LimitReader(r, int64(file.UncompressedSize64)+1))
		r.Close()
		if readErr != nil || count != int64(file.UncompressedSize64) {
			return e, nil, errors.New("ZIP member was incomplete or invalid")
		}
		if capture {
			contents[file.Name] = data.Bytes()
		}
		expanded += count
		e.Files = append(e.Files, ArtifactPackageFile{file.Name, count, hex.EncodeToString(h.Sum(nil))})
	}
	if len(e.Files) == 0 {
		return e, nil, errors.New("ZIP archive contains no files")
	}
	slices.SortFunc(e.Files, func(a, b ArtifactPackageFile) int { return strings.Compare(a.Path, b.Path) })
	e.PackageSHA256 = artifactDataSHA256(raw)
	e.PackageBytes = int64(len(raw))
	e.ManifestSHA256 = hash(struct {
		Version string                `json:"version"`
		Files   []ArtifactPackageFile `json:"files"`
	}{e.Version, e.Files})
	return e, contents, nil
}
