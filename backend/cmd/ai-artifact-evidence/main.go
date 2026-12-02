package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/hjh006/scarlet-plume/backend/pkg/aisecurity"
)

const maxDefinitions = 4 << 20

type evidence struct {
	aisecurity.ArtifactPackageEvidence
	MCPDefinitionDigests map[string]string `json:"mcpDefinitionDigests,omitempty"`
	MCPDefinitionsDigest string            `json:"mcpDefinitionsDigest,omitempty"`
}

func openRegular(name string, limit int64) (*os.File, os.FileInfo, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, nil, errors.New("expected a regular file within the size limit")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() || !opened.ModTime().Equal(info.ModTime()) {
		f.Close()
		return nil, nil, errors.New("input changed while opening")
	}
	return f, info, nil
}

func addMCPDefinitions(e *evidence, name string) error {
	f, _, err := openRegular(name, maxDefinitions)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDefinitions+1))
	if err != nil || len(data) > maxDefinitions {
		return errors.New("could not read bounded MCP definitions")
	}
	var definitions []json.RawMessage
	if err := json.Unmarshal(data, &definitions); err != nil || len(definitions) == 0 || len(definitions) > 64 {
		return errors.New("expected JSON array with 1–64 MCP Tool objects")
	}
	tool := aisecurity.Tool{Protocol: "mcp_http", DefinitionDigests: make(map[string]string, len(definitions))}
	for _, definition := range definitions {
		digest, err := aisecurity.ToolDefinitionDigest(definition)
		if err != nil {
			return err
		}
		var fields map[string]json.RawMessage
		var name string
		if err := json.Unmarshal(definition, &fields); err != nil || json.Unmarshal(fields["name"], &name) != nil || tool.DefinitionDigests[name] != "" {
			return errors.New("invalid or duplicate MCP action")
		}
		tool.Actions = append(tool.Actions, name)
		tool.DefinitionDigests[name] = digest
	}
	e.MCPDefinitionDigests = tool.DefinitionDigests
	e.MCPDefinitionsDigest = aisecurity.MCPDefinitionsDigest(tool)
	return nil
}

func run() error {
	packagePath := flag.String("package", "", "immutable ZIP of the full Skill or MCP package")
	definitionsPath := flag.String("mcp-definitions", "", "optional JSON array of exact provider Tool definitions")
	catalogPath := flag.String("catalog", "", "managed Skill admission using the current private published catalog JSON")
	var request aisecurity.ManagedSkillRequest
	flag.StringVar(&request.CatalogDigest, "catalog-digest", "", "expected digest from the current trusted publication")
	flag.StringVar(&request.ApplicationID, "application", "", "fixed managed application ID")
	flag.StringVar(&request.SkillID, "skill", "", "exact admitted Skill ID")
	flag.StringVar(&request.Version, "skill-version", "", "exact admitted Skill version")
	flag.StringVar(&request.Member, "member", "", "regular archive member to release, default SKILL.md")
	flag.Parse()
	if *packagePath == "" || flag.NArg() != 0 {
		return errors.New("provide -package FILE")
	}
	f, _, err := openRegular(*packagePath, aisecurity.MaxArtifactArchiveBytes)
	if err != nil {
		return err
	}
	defer f.Close()
	if *catalogPath != "" || request != (aisecurity.ManagedSkillRequest{}) {
		if *catalogPath == "" || request.CatalogDigest == "" || request.ApplicationID == "" ||
			request.SkillID == "" || request.Version == "" || *definitionsPath != "" {
			return errors.New("managed Skill admission requires -catalog, -catalog-digest, -application, -skill and -skill-version")
		}
		load := func(context.Context) (aisecurity.Config, error) {
			current, info, err := openRegular(*catalogPath, 4<<20)
			if err != nil {
				return aisecurity.Config{}, err
			}
			defer current.Close()
			if info.Mode().Perm()&0o077 != 0 {
				return aisecurity.Config{}, errors.New("catalog requires owner-only access")
			}
			return aisecurity.ReadManagedSkillCatalog(io.LimitReader(current, (4<<20)+1))
		}
		content, err := aisecurity.ReadManagedSkill(context.Background(), load, request, f)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(content)
		return err
	}
	pack, err := aisecurity.InspectArtifactPackage(f)
	if err != nil {
		return err
	}
	evidence := evidence{ArtifactPackageEvidence: pack}
	if *definitionsPath != "" {
		if err := addMCPDefinitions(&evidence, *definitionsPath); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(evidence)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
