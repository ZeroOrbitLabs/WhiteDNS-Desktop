package model

import (
	"bytes"
	"encoding/json"
)

// CloneAppState deep-copies the state handed to Wails. Wails marshals the
// returned value after the app lock is released; a shallow copy would race
// with concurrent mutation of slices, maps and pointed-to profiles.
func CloneAppState(state AppState) AppState {
	raw, err := json.Marshal(state)
	if err != nil {
		return state
	}
	var clone AppState
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&clone); err != nil {
		return state
	}
	for i := range clone.SettingsProfiles {
		if clone.SettingsProfiles[i].CottenDNSOptions != nil {
			normalized := normalizeJSONNumbers(*clone.SettingsProfiles[i].CottenDNSOptions).(map[string]any)
			clone.SettingsProfiles[i].CottenDNSOptions = &normalized
		}
	}
	return clone
}

// CloneRuntimeStatus deep-copies runtime status (log/resolver slices).
func CloneRuntimeStatus(status RuntimeStatus) RuntimeStatus {
	raw, err := json.Marshal(status)
	if err != nil {
		return status
	}
	var clone RuntimeStatus
	if err := json.Unmarshal(raw, &clone); err != nil {
		return status
	}
	return clone
}

// normalizeJSONNumbers turns json.Number values back into int/float64 so a
// cloned state keeps the numeric types the rest of the app expects.
func normalizeJSONNumbers(value any) any {
	switch typed := value.(type) {
	case json.Number:
		if integer, err := typed.Int64(); err == nil {
			return int(integer)
		}
		if floating, err := typed.Float64(); err == nil {
			return floating
		}
		return typed.String()
	case map[string]any:
		for key, item := range typed {
			typed[key] = normalizeJSONNumbers(item)
		}
		return typed
	case []any:
		for i, item := range typed {
			typed[i] = normalizeJSONNumbers(item)
		}
		return typed
	default:
		return value
	}
}
