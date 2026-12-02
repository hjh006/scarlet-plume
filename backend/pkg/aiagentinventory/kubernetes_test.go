package aiagentinventory

import (
	"strings"
	"testing"
	"time"
)

func TestReadDeploymentsRejectsPartialOrOutOfScopeLists(t *testing.T) {
	const base = `{"kind":"DeploymentList","apiVersion":"apps/v1","metadata":{},"items":[
		{"metadata":{"namespace":"pilot","uid":"u1","name":"agent","labels":{"scarletplume.io/ai-agent":"true"},"annotations":{"scarletplume.io/environment":"test"}}}
	]}`
	now := time.Now().UTC()
	ok, err := ReadDeployments(strings.NewReader(base), "pilot", now)
	if err != nil || ok.DeploymentCount != 1 || len(ok.Assets) != 1 {
		t.Fatalf("valid native deployment list: %+v, %v", ok, err)
	}
	for name, body := range map[string]string{
		"server pagination":   strings.Replace(base, `"metadata":{}`, `"metadata":{"continue":"opaque"}`, 1),
		"foreign namespace":   strings.Replace(base, `"namespace":"pilot"`, `"namespace":"other"`, 1),
		"resource kind":       strings.Replace(base, "DeploymentList", "SecretList", 1),
		"missing environment": strings.Replace(base, `"scarletplume.io/environment":"test"`, `"unrelated":"test"`, 1),
		"trailing data":       base + "{}",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadDeployments(strings.NewReader(body), "pilot", now)
			if err == nil {
				t.Fatal("invalid manifest was accepted")
			}
		})
	}
}
