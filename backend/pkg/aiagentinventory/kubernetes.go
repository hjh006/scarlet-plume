// Package aiagentinventory projects only explicit Agent inventory metadata.
package aiagentinventory

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const KubernetesPath = "/api/v1/ai-security/agent-inventory/kubernetes"
const KubernetesTokenPrefix = "spaik_"
const maxDeploymentListBytes = 16 << 20

var namespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var referencePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)

type Asset struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Platform      string `json:"platform"`
	Environment   string `json:"environment"`
	Owner         string `json:"owner,omitempty"`
	ApplicationID string `json:"applicationId,omitempty"`
}

type KubernetesObservation struct {
	Namespace       string    `json:"namespace"`
	ObservedAt      time.Time `json:"observedAt"`
	DeploymentCount int       `json:"deploymentCount"`
	Assets          []Asset   `json:"assets"`
}

func ValidNamespace(namespace string) bool { return namespacePattern.MatchString(namespace) }

// ValidKubernetesObservation also applies at ingestion, independently from the
// operator-side collector.
func ValidKubernetesObservation(observed KubernetesObservation) bool {
	if !ValidNamespace(observed.Namespace) || observed.ObservedAt.IsZero() || observed.Assets == nil ||
		len(observed.Assets) > 100 || observed.DeploymentCount < len(observed.Assets) || observed.DeploymentCount > 1000 {
		return false
	}
	ids := make(map[string]bool, len(observed.Assets))
	for _, asset := range observed.Assets {
		if !referencePattern.MatchString(asset.ID) || !referencePattern.MatchString(asset.Name) || asset.Platform != "kubernetes" ||
			!referencePattern.MatchString(asset.Environment) || asset.ApplicationID != "" && !referencePattern.MatchString(asset.ApplicationID) ||
			utf8.RuneCountInString(asset.Owner) > 120 || strings.IndexFunc(asset.Owner, unicode.IsControl) >= 0 || ids[asset.ID] {
			return false
		}
		ids[asset.ID] = true
	}
	return true
}

func ReadDeployments(in io.Reader, namespace string, observedAt time.Time) (KubernetesObservation, error) {
	var list struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				UID         string            `json:"uid"`
				Name        string            `json:"name"`
				Namespace   string            `json:"namespace"`
				Labels      map[string]string `json:"labels"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	data, err := io.ReadAll(io.LimitReader(in, maxDeploymentListBytes+1))
	if err != nil || len(data) > maxDeploymentListBytes {
		return KubernetesObservation{}, errors.New("deployment list missing or exceeds 16 MiB")
	}
	if err = json.Unmarshal(data, &list); err != nil {
		return KubernetesObservation{}, errors.New("invalid deployment list JSON")
	}
	nativeList := list.APIVersion == "apps/v1" && list.Kind == "DeploymentList"
	if list.Items == nil || !nativeList && (list.APIVersion != "v1" || list.Kind != "List") ||
		list.Metadata.Continue != "" || len(list.Items) > 1000 || !ValidNamespace(namespace) {
		return KubernetesObservation{}, errors.New("expected a complete deployment list for one namespace, at most 1000 items")
	}
	out := KubernetesObservation{Namespace: namespace, ObservedAt: observedAt, DeploymentCount: len(list.Items), Assets: []Asset{}}
	for _, item := range list.Items {
		m := item.Metadata
		kind := item.Kind == "Deployment" && item.APIVersion == "apps/v1"
		if m.Namespace != namespace || !kind && !(nativeList && item.Kind == "" && item.APIVersion == "") || m.UID == "" || m.Name == "" {
			return KubernetesObservation{}, errors.New("deployment list contains a different namespace or resource type")
		}
		if m.Labels["scarletplume.io/ai-agent"] == "true" {
			out.Assets = append(out.Assets, Asset{
				ID: m.UID, Name: m.Name, Platform: "kubernetes", Environment: m.Annotations["scarletplume.io/environment"],
				Owner: m.Annotations["scarletplume.io/owner"], ApplicationID: m.Annotations["scarletplume.io/application-id"],
			})
		}
	}
	if !ValidKubernetesObservation(out) {
		return KubernetesObservation{}, errors.New("invalid or excessive opt-in Agent labels or annotations")
	}
	return out, nil
}
