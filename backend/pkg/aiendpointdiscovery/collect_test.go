package aiendpointdiscovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOptInMarkerDigestIsBoundedStableAndPrivate(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".codex", "skills")
	allowed := filepath.Join(root, "allowed-skill", "SKILL.md")
	oversize := filepath.Join(root, "oversize-skill", "SKILL.md")
	makeMarker(t, allowed)
	makeMarker(t, oversize)
	private := "fixture marker content stays on device"
	if err := os.WriteFile(allowed, []byte(private), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oversize, []byte(strings.Repeat("q", maxMarkerBytes+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if old := Collect(home); len(old.Skills) != 2 || old.Skills[0].MarkerDigest != "" || scanStatus(old, "codex") != Complete {
		t.Fatal("default collector read or reported marker content", old.Skills)
	}
	fingerprint := func() string {
		t.Helper()
		out := CollectWithSkillFingerprints(home)
		out.DeviceRef = strings.Repeat("a", 64)
		out.ObservedAt = time.Now()
		if err := out.Validate(); err != nil {
			t.Fatal(err)
		}
		if len(out.Skills) != 2 || out.Skills[0].Name != "allowed-skill" || out.Skills[1].MarkerDigest != "" || scanStatus(out, "codex") != Partial {
			t.Fatal("opt-in scan did not handle the byte limit", out.Skills)
		}
		wire, err := json.Marshal(out)
		if err != nil || strings.Contains(string(wire), private) || strings.Contains(string(wire), home) {
			t.Fatal("marker data escaped local processing")
		}
		return out.Skills[0].MarkerDigest
	}
	sum := sha256.Sum256([]byte(private))
	first := fingerprint()
	if first != hex.EncodeToString(sum[:]) || fingerprint() != first {
		t.Fatal("same bytes did not produce a stable marker digest")
	}
	if err := os.WriteFile(allowed, []byte("updated marker bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if next := fingerprint(); next == "" || next == first {
		t.Fatal("updated marker did not change its digest")
	}
}

func makeMarker(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("private fixture body never sent"), 0600); err != nil {
		t.Fatal(err)
	}
}

func scanStatus(report Report, runtime string) string {
	for _, scan := range report.SkillScans {
		if scan.Runtime == runtime {
			return scan.Status
		}
	}
	return ""
}

func TestCollectOnlyImmediateRegularExactSkillMarkers(t *testing.T) {
	home := t.TempDir()
	codex := filepath.Join(home, ".codex", "skills")
	makeMarker(t, filepath.Join(codex, "inventory-fixture", "SKILL.md"))
	makeMarker(t, filepath.Join(codex, "not-exact", "skill.md"))
	makeMarker(t, filepath.Join(codex, "group", "nested-fixture", "SKILL.md"))
	makeMarker(t, filepath.Join(codex, "custom.name", "SKILL.md"))
	makeMarker(t, filepath.Join(codex, "file-is-extra", "SKILL.md", "unused"))
	makeMarker(t, filepath.Join(home, ".agents", "skills", "shared-fixture", "SKILL.md"))
	makeMarker(t, filepath.Join(home, ".config", "opencode", "skills", "opencode-fixture", "SKILL.md"))
	makeMarker(t, filepath.Join(home, "unrecognized", "skills", "unexpected-fixture", "SKILL.md"))

	report := Collect(home)
	report.DeviceRef, report.ObservedAt = strings.Repeat("a", 64), time.Now().UTC()
	if err := report.Validate(); err != nil {
		t.Fatal(err)
	}
	want := []Skill{{Runtime: "agents", Name: "shared-fixture"}, {Runtime: "codex", Name: "inventory-fixture"}, {Runtime: "opencode", Name: "opencode-fixture"}}
	if !reflect.DeepEqual(report.Skills, want) {
		t.Fatalf("skills=%+v want=%+v", report.Skills, want)
	}
	if scanStatus(report, "codex") != Complete || scanStatus(report, "claude") != Complete {
		t.Fatalf("read and absent known roots should have complete bounded coverage: %+v", report.SkillScans)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"private fixture", home, "SKILL.md", "unrecognized", "custom.name", "nested-fixture", "userName", "endpointPath", "commandLine"} {
		if strings.Contains(string(raw), private) {
			t.Fatalf("metadata escaped the bounded report as %q", private)
		}
	}
}

func TestCollectDoesNotFollowRedirectedRootFolderOrMarker(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	outsideSkill := filepath.Join(outside, "outside-fixture")
	makeMarker(t, filepath.Join(outsideSkill, "SKILL.md"))
	codex := filepath.Join(home, ".codex", "skills")
	makeMarker(t, filepath.Join(codex, "normal-fixture", "SKILL.md"))
	if err := os.Mkdir(filepath.Join(codex, "marker-link"), 0700); err != nil {
		t.Fatal(err)
	}
	for target, link := range map[string]string{
		outside:                                 filepath.Join(home, ".claude"),
		outsideSkill:                            filepath.Join(codex, "folder-link"),
		filepath.Join(outsideSkill, "SKILL.md"): filepath.Join(codex, "marker-link", "SKILL.md"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Skip("creating symbolic links requires a platform testing privilege")
		}
	}
	report := Collect(home)
	if scanStatus(report, "codex") != Partial || scanStatus(report, "claude") != Unavailable ||
		!reflect.DeepEqual(report.Skills, []Skill{{Runtime: "codex", Name: "normal-fixture"}}) {
		t.Fatalf("redirected objects appeared in %+v", report)
	}
	homeAlias := filepath.Join(t.TempDir(), "home-alias")
	if err := os.Symlink(home, homeAlias); err != nil {
		t.Fatal(err)
	}
	redirected := Collect(homeAlias)
	if len(redirected.Skills) != 0 || scanStatus(redirected, "codex") != Unavailable {
		t.Fatalf("redirected home counted as covered: %+v", redirected)
	}
}

func TestCollectionCapsVisibleSkillMetadata(t *testing.T) {
	home := t.TempDir()
	for index := range MaxSkills + 1 {
		makeMarker(t, filepath.Join(home, ".codex", "skills", fmt.Sprintf("skill-%03d", index), "SKILL.md"))
	}
	report := Collect(home)
	if len(report.Skills) != MaxSkills || scanStatus(report, "codex") != Partial {
		t.Fatalf("inventory cap was not explicit: items=%d status=%s", len(report.Skills), scanStatus(report, "codex"))
	}
}

func TestExactExecutableAliases(t *testing.T) {
	for _, test := range []struct{ platform, executable, want string }{
		{"darwin", "Codex", "codex"},
		{"darwin", "Cursor", "cursor"},
		{"darwin", "Cursor Helper", ""},
		{"darwin", "node /secret/codex", ""},
		{"linux", "opencode", "opencode"},
		{"linux", "Codex", ""},
		{"linux", "fake-codex", ""},
		{"windows", "Claude.EXE", "claude"},
		{"windows", "OpenClaw.exe", "openclaw"},
		{"windows", "C:\\Users\\private\\Codex.exe", ""},
		{"windows", "Node.exe", ""},
		{"windows", "WİNDSURF.exe", ""},
		{"other", "codex", ""},
	} {
		if got := toolForExecutable(test.platform, test.executable); got != test.want {
			t.Errorf("%s/%q got=%q want=%q", test.platform, test.executable, got, test.want)
		}
	}
}

func TestReportRejectsUnboundedAndUnsubstantiatedFacts(t *testing.T) {
	baseline := func() Report {
		return Report{
			DeviceRef: strings.Repeat("a", 64), OS: "linux", ObservedAt: time.Now().UTC(),
			ProcessScan: Partial, Tools: []string{"codex"},
			SkillScans: []SkillScan{{"codex", Complete}}, Skills: []Skill{{Runtime: "codex", Name: "test-skill"}},
		}
	}
	if err := baseline().Validate(); err != nil {
		t.Fatal(err)
	}
	for label, mutate := range map[string]func(*Report){
		"device ID":            func(r *Report) { r.DeviceRef = "real-device" },
		"unknown OS":           func(r *Report) { r.OS = "custom-os" },
		"unsupported process":  func(r *Report) { r.OS = "other" },
		"unknown tool":         func(r *Report) { r.Tools = []string{"other-tool"} },
		"unavailable process":  func(r *Report) { r.ProcessScan = Unavailable },
		"duplicated tools":     func(r *Report) { r.Tools = append(r.Tools, r.Tools[0]) },
		"duplicated status":    func(r *Report) { r.SkillScans = append(r.SkillScans, r.SkillScans[0]) },
		"unscanned skill":      func(r *Report) { r.Skills[0].Runtime = "agents" },
		"unavailable skill":    func(r *Report) { r.SkillScans[0].Status = Unavailable },
		"disallowed runtime":   func(r *Report) { r.SkillScans[0].Runtime = "unknown"; r.Skills[0].Runtime = "unknown" },
		"skill path":           func(r *Report) { r.Skills[0].Name = "../test-skill" },
		"overlong skill name":  func(r *Report) { r.Skills[0].Name = strings.Repeat("a", 65) },
		"duplicate skill name": func(r *Report) { r.Skills = append(r.Skills, r.Skills[0]) },
		"fake marker digest":   func(r *Report) { r.Skills[0].MarkerDigest = strings.Repeat("X", 64) },
		"two marker digests for one skill": func(r *Report) {
			second := r.Skills[0]
			second.MarkerDigest = strings.Repeat("a", 64)
			r.Skills = append(r.Skills, second)
		},
	} {
		t.Run(label, func(t *testing.T) {
			report := baseline()
			mutate(&report)
			if err := report.Validate(); err == nil {
				t.Fatal("invalid inventory was accepted")
			}
		})
	}
}
