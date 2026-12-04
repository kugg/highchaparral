package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.com/ata/voip-gateway/internal/callapproval"
)

func TestOfflineStageCannotRedialOrChooseMaze(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if stage(dir, "nolltest1") != nil {
		t.Fatal("offline approved stage unavailable")
	}
	key, err := ownedKey(filepath.Join(dir, "approval.key"))
	if err != nil || len(key) != 32 {
		t.Fatal("private one-use key not stored")
	}
	path := filepath.Join(dir, "attempt-nolltest1.json")
	if _, err := callapproval.Read(path); err != nil {
		t.Fatal("approval stage invalid")
	}
	if err := stage(dir, "nolltest2"); err == nil {
		t.Fatal("second stage accepted in the same one-use directory")
	}
	if err := callapproval.Commit(path, "2089", key); err == nil {
		t.Fatal("Maze substituted for approved Network Announcement")
	}
	if _, err := os.Stat(path + ".spent"); !os.IsNotExist(err) {
		t.Fatal("wrong target consumed the stage")
	}
	if err := os.Chmod(filepath.Join(dir, "approval.key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ownedKey(filepath.Join(dir, "approval.key")); err == nil {
		t.Fatal("group-readable approval key accepted")
	}
}

func TestNollCommandDefaultsToNoNetwork(t *testing.T) {
	var output bytes.Buffer
	if err := run(nil, &output); err != nil || strings.TrimSpace(output.String()) != "DRY_RUN_NOLL_NO_PHONE_OR_PROVIDER" {
		t.Fatal("default Noll command was not inert")
	}
	if err := run([]string{"--run", "--stage"}, &output); err == nil {
		t.Fatal("conflicting live and stage operation accepted")
	}
}
