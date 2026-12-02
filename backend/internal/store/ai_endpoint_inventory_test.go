package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hjh006/scarlet-plume/backend/pkg/aiendpointdiscovery"
)

func TestEndpointAIInventoryPreviewAndSourceCapacity(t *testing.T) {
	f := assessmentSourceTestStore(t)
	ctx := t.Context()
	digest := assessmentDigest(f.ws.Slug)
	source, err := f.repo.CreateOperationsSource(ctx, f.ws.ID, f.user.ID, OperationsSourceInput{Name: "Synthetic endpoint discovery", Kind: "security_events", OwnerTeam: "Security"}, digest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Exec(ctx, `
		INSERT INTO plume.ai_endpoint_inventory(workspace_id,source_id,device_ref,observed_at,report_digest,report)
		SELECT $1,$2,device,observed,$3,jsonb_build_object('deviceRef',device,'observedAt',observed,
			'os','linux','processScan','complete','tools','[]'::jsonb,'skills','[]'::jsonb,'skillScans','[]'::jsonb)
		FROM (SELECT lpad(to_hex(i),64,'0') AS device,
			now()-CASE WHEN i=1 THEN interval '31 days' ELSE interval '1 day' END AS observed
			FROM generate_series(1,$4::int) AS i) candidates
	`, f.ws.ID, source.ID, digest, endpointAIDeviceLimit)
	if err != nil {
		t.Fatal(err)
	}
	report := aiendpointdiscovery.Report{DeviceRef: strings.Repeat("a", 64), OS: "linux", ObservedAt: time.Now(), ProcessScan: aiendpointdiscovery.Unavailable}
	if _, err = f.repo.ReceiveEndpointAIDiscovery(ctx, digest, report); err != nil {
		t.Fatal("expired inventory failed to free capacity", err)
	}
	inventory, err := f.repo.EndpointAIInventory(ctx, f.ws.ID, f.user.ID)
	if err != nil || !inventory.HasMore || len(inventory.Items) != endpointAIListLimit || inventory.Items[0].DeviceRef != report.DeviceRef || !inventory.Items[0].Fresh {
		t.Fatal("bounded newest preview failed", inventory.Limit, inventory.HasMore, len(inventory.Items), err)
	}
	var stored int
	if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM plume.ai_endpoint_inventory WHERE source_id=$1`, source.ID).Scan(&stored); err != nil || stored != endpointAIDeviceLimit {
		t.Fatal("source inventory did not preserve its capacity", stored, err)
	}
	report.DeviceRef = strings.Repeat("b", 64)
	if _, err = f.repo.ReceiveEndpointAIDiscovery(ctx, digest, report); !errors.Is(err, ErrRuntimeLimit) {
		t.Fatal("source accepted more devices than its declared limit", err)
	}
}
