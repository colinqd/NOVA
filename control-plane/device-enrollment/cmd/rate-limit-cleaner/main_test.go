package main

import (
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadConfigDefaultsAndOverrides(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		databaseURLEnv: "postgres://cleaner:secret@localhost:5432/nova",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.batchSize != 500 || cfg.maxBatches != 20 || cfg.interval != 5*time.Minute {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfg, err = loadConfig(env(map[string]string{
		databaseURLEnv: "postgres://cleaner:secret@localhost:5432/nova",
		batchSizeEnv:   "1000",
		maxBatchesEnv:  "50",
		intervalEnv:    "30s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.batchSize != 1000 || cfg.maxBatches != 50 || cfg.interval != 30*time.Second {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}
}

func TestLoadConfigRejectsMissingDatabaseURL(t *testing.T) {
	_, err := loadConfig(env(map[string]string{}))
	if err == nil || !strings.Contains(err.Error(), databaseURLEnv) {
		t.Fatalf("missing database URL error=%v", err)
	}
}

func TestLoadConfigRejectsOutOfRangeValues(t *testing.T) {
	base := map[string]string{
		databaseURLEnv: "postgres://cleaner:secret@localhost:5432/nova",
	}
	cases := []map[string]string{
		{databaseURLEnv: base[databaseURLEnv], batchSizeEnv: "0"},
		{databaseURLEnv: base[databaseURLEnv], batchSizeEnv: "10001"},
		{databaseURLEnv: base[databaseURLEnv], maxBatchesEnv: "0"},
		{databaseURLEnv: base[databaseURLEnv], maxBatchesEnv: "101"},
		{databaseURLEnv: base[databaseURLEnv], intervalEnv: "500ms"},
		{databaseURLEnv: base[databaseURLEnv], intervalEnv: "25h"},
		{databaseURLEnv: base[databaseURLEnv], intervalEnv: "not-a-duration"},
	}
	for _, values := range cases {
		if _, err := loadConfig(env(values)); err == nil {
			t.Fatalf("invalid configuration accepted: %+v", values)
		}
	}
}
