package aisecurity

import (
	"errors"
	"net/http"
)

const (
	mcpExpectedArtifactVersion = "X-Scarlet-Mcp-Expected-Version"
	mcpExpectedArtifactDigest  = "X-Scarlet-Mcp-Expected-Sha256"
	mcpDeployedArtifactVersion = "X-Scarlet-Mcp-Deployed-Version"
	mcpDeployedArtifactDigest  = "X-Scarlet-Mcp-Deployed-Sha256"
)

var errMCPArtifactDeployment = errors.New("MCP deployment does not match the signed artifact")

func setMCPArtifactExpectation(headers http.Header, statement ArtifactStatement) {
	if statement.Digest != "" {
		headers.Set(mcpExpectedArtifactVersion, statement.Version)
		headers.Set(mcpExpectedArtifactDigest, statement.Digest)
	}
}

func exactMCPArtifactHeader(headers http.Header, name, want string) bool {
	values := headers.Values(name)
	return len(values) == 1 && values[0] == want
}

func mcpArtifactDeploymentMatches(headers http.Header, statement ArtifactStatement) bool {
	return statement.Digest == "" ||
		exactMCPArtifactHeader(headers, mcpDeployedArtifactVersion, statement.Version) &&
			exactMCPArtifactHeader(headers, mcpDeployedArtifactDigest, statement.Digest)
}

// BindMCPArtifact protects a single authenticated, fixed MCP deployment. Its
// caller supplies independently measured deployment identity and must bind next
// to that exact immutable deployment for the lifetime of the handler.
func BindMCPArtifact(next http.Handler, version, sha256 string) (http.Handler, error) {
	if next == nil || !validID(version) || !digest.MatchString(sha256) {
		return nil, errMCPArtifactDeployment
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !exactMCPArtifactHeader(r.Header, mcpExpectedArtifactVersion, version) ||
			!exactMCPArtifactHeader(r.Header, mcpExpectedArtifactDigest, sha256) {
			http.Error(w, "Artifact deployment mismatch", http.StatusConflict)
			return
		}
		w.Header().Set(mcpDeployedArtifactVersion, version)
		w.Header().Set(mcpDeployedArtifactDigest, sha256)
		next.ServeHTTP(w, r)
	}), nil
}
