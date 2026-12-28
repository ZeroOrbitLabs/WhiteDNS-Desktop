package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// Saved state from before the StormDNS engine was removed (1.4.28) must
// load safely: the legacy listen fields keep their values under the new
// names, and the legacy import type migrates to MasterDNS.
func TestSettingsProfileUnmarshalMigratesLegacyStormDNSListenFields(t *testing.T) {
	raw := []byte(`{
		"id": "settings-legacy",
		"name": "Legacy",
		"importType": "stormdns",
		"stormDnsListenIp": "127.0.0.2",
		"stormDnsListenPort": 19087,
		"startupMode": "logs",
		"pingWatchdogSeconds": 60
	}`)
	var profile SettingsProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.MasterDNSListenIP != "127.0.0.2" || profile.MasterDNSListenPort != 19087 {
		t.Fatalf("legacy listen fields were not migrated: %#v", profile)
	}
	if got := NormalizeImportType(profile.ImportType); got != ImportTypeMasterDNS {
		t.Fatalf("legacy import type should migrate to MasterDNS, got %q", got)
	}

	encoded, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "stormDnsListen") {
		t.Fatalf("migrated profile should not re-emit legacy field names: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"masterDnsListenPort":19087`) {
		t.Fatalf("migrated profile should emit the new field names: %s", encoded)
	}
}

func TestSettingsProfileUnmarshalPrefersCurrentListenFields(t *testing.T) {
	raw := []byte(`{
		"masterDnsListenIp": "127.0.0.3",
		"masterDnsListenPort": 19088,
		"stormDnsListenIp": "127.0.0.2",
		"stormDnsListenPort": 19087
	}`)
	var profile SettingsProfile
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.MasterDNSListenIP != "127.0.0.3" || profile.MasterDNSListenPort != 19088 {
		t.Fatalf("current listen fields should win over legacy ones: %#v", profile)
	}
}
