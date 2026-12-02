package collector

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDiscoveryTiDBSubmittedScope(t *testing.T) {
	c := DiscoveryConfig{Provider: "mysql", System: "tidb", Database: "discovery_sample", Scopes: []string{"customers"}}
	for _, test := range []struct {
		database, schema, table string
		valid                   bool
	}{
		{"discovery_sample", "discovery_sample", "customers", true},
		{"discovery_sample", "discovery_sample", "Customers", false},
		{"discovery_sample", "discovery_sample", "other_table", false},
		{"discovery_sample", "other_schema", "customers", false},
		{"other_db", "discovery_sample", "customers", false},
	} {
		r := newDiscoveryResult()
		r.Tables = []DiscoveryTable{blankDiscoveryTable(test.database, test.schema, test.table)}
		if err := ValidateDiscoveryResult(c, r); (err == nil) != test.valid {
			t.Errorf("scope %s.%s.%s validity mismatch: %v", test.database, test.schema, test.table, err)
		}
	}
}

func TestDiscoveryTiDBLive(t *testing.T) {
	dsn := os.Getenv("SCARLET_TIDB_TEST_DSN")
	if dsn == "" {
		t.Skip("set SCARLET_TIDB_TEST_DSN to a disposable TiDB fixture")
	}
	rule := DiscoveryRule{Key: "customer.department", Version: 1, Name: "部门词典", Kind: "dictionary", Target: "content", Category: "business", Dictionary: []string{"operations"}}
	c := DiscoveryConfig{Provider: "mysql", System: "tidb", Database: "discovery_sample", Scopes: []string{"customers"}, Rules: append(BuiltinDiscoveryRules(), rule)}
	r, err := Discover(t.Context(), c, dsn, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateDiscoveryResult(c, r); err != nil {
		t.Fatal(err)
	}
	if len(r.Tables) != 1 || r.Tables[0].Name != "customers" || r.Tables[0].ScannedRows != 2 {
		t.Fatal("the scoped TiDB inventory must contain only the two authorized synthetic rows")
	}
	table := r.Tables[0]
	if table.Comment == "" || !slices.Contains(table.Constraints, "PRIMARY:PRIMARY KEY") || table.PermissionsStatus != "current_account_visible_grants" {
		t.Fatal("TiDB metadata or permission provenance is missing")
	}
	var custom, email bool
	for _, f := range table.Fields {
		for _, h := range f.Hits {
			custom = custom || h.RuleKey == "customer.department" && h.MatchCount == 1
			email = email || h.RuleKey == "builtin.email" && h.MatchCount == 2
		}
	}
	if !custom || !email {
		t.Fatal("TiDB sample aggregation did not preserve the expected match counts")
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "alice@example.invalid") || strings.Contains(string(raw), "13800000000") {
		t.Fatal("raw data must remain in the customer environment")
	}
	t.Log("TiDB catalog, table scope, read-only account grants and sample aggregates verified")
}

func TestDiscoveryTiDBRejectsMySQLLive(t *testing.T) {
	dsn := os.Getenv("SCARLET_MYSQL_TEST_DSN")
	if dsn == "" {
		t.Skip("set SCARLET_MYSQL_TEST_DSN to a disposable MySQL fixture")
	}
	c := DiscoveryConfig{Provider: "mysql", System: "tidb", Database: "discovery_sample"}
	r, err := Discover(t.Context(), c, dsn, "", true)
	if err == nil || !strings.Contains(err.Error(), "未能证实为TiDB") || len(r.Tables) != 0 {
		t.Fatal("a MySQL server must not produce a TiDB observation")
	}
}
