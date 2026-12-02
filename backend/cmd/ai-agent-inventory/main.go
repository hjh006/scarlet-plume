// ai-agent-inventory reads one approved Kubernetes deployment list from stdin.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aiagentinventory"
)

func main() {
	namespace := flag.String("namespace", "", "Kubernetes namespace approved for collection")
	origin := flag.String("origin", "", "Scarlet HTTPS origin, omit to output the projection on stdout")
	local := flag.Bool("local", false, "allow an explicitly local HTTP loopback for tests")
	flag.Parse()
	if err := run(os.Stdin, os.Stdout, *namespace, *origin, os.Getenv("SCARLET_AGENT_INVENTORY_TOKEN"), *local); err != nil {
		log.Fatal(err)
	}
}

func run(in io.Reader, out io.Writer, namespace, origin, token string, local bool) error {
	observation, err := aiagentinventory.ReadDeployments(in, namespace, time.Now().UTC())
	if err != nil {
		return err
	}
	if origin == "" {
		return json.NewEncoder(out).Encode(observation)
	}
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != "" && u.Path != "/" {
		return errors.New("a Scarlet HTTPS origin without a path, credentials, query or fragment is required")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(local && u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
		return errors.New("HTTPS is required for inventory submission")
	}
	prefix := aiagentinventory.KubernetesTokenPrefix
	if !strings.HasPrefix(token, prefix) || len(token) != len(prefix)+43 {
		return errors.New("SCARLET_AGENT_INVENTORY_TOKEN must contain the dedicated source token")
	}
	payload, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	u.Path, u.RawPath = aiagentinventory.KubernetesPath, ""
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	response, err := client.Do(req)
	if err != nil {
		return errors.New("could not submit inventory to the configured Scarlet origin")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("inventory submission returned HTTP %d", response.StatusCode)
	}
	_, err = fmt.Fprintf(out, "Submitted %d opt-in Agent deployments from %d deployments in namespace %s.\n",
		len(observation.Assets), observation.DeploymentCount, observation.Namespace)
	return err
}
