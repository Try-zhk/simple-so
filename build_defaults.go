package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"sync"
)

var buildDefaults = map[string]string{}

// buildDefaultsMu guards the map: production only writes during
// loadBuildDefaults, but async refresh goroutines read it while
// tests swap entries, and the race detector rightly objects.
var buildDefaultsMu sync.RWMutex

func buildDefaultValue(key string) (string, bool) {
	buildDefaultsMu.RLock()
	v, ok := buildDefaults[key]
	buildDefaultsMu.RUnlock()
	return v, ok
}

func setBuildDefault(key, value string) {
	buildDefaultsMu.Lock()
	if value == "" {
		delete(buildDefaults, key)
	} else {
		buildDefaults[key] = value
	}
	buildDefaultsMu.Unlock()
}

func loadBuildDefaults(encoded string) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return
	}
	var values map[string]string
	if err := json.Unmarshal(raw, &values); err != nil {
		return
	}
	for key, value := range values {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key != "" && value != "" {
			setBuildDefault(key, value)
		}
	}
}

func buildEnv(key, def string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	if v, _ := buildDefaultValue(key); strings.TrimSpace(v) != "" {
		value := strings.TrimSpace(v)
		return value
	}
	return def
}
