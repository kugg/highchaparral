package handsetcheck

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"example.com/ata/voip-gateway/internal/serviceconfig"
)

func attemptDir(t *testing.T) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompetingAttemptsHaveOneDurableWinner(t *testing.T) {
	path := attemptDir(t)
	config := serviceconfig.Config{ARIPassword: "synthetic-key-for-this-test", UpstreamUsername: "fixture"}
	peer := &x509.Certificate{Raw: []byte("fixture")}
	binding := Binding(config, serviceconfig.HandsetRoute{AOR: "51", Destination: "5432"}, peer)
	wrong := Binding(config, serviceconfig.HandsetRoute{AOR: "52", Destination: "5432"}, peer)
	stage, err := OpenAttempt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	now := time.Now()
	if stage.Reserve(binding, now) != nil || stage.Reserve(binding, now) == nil || stage.Spend(wrong, now) == nil ||
		stage.Spend(binding, now.Add(time.Hour)) == nil || stage.Record(Result{}) == nil {
		t.Fatal("approval accepted a redeclaration, rebind, expired run or orphan result")
	}
	copyPath := attemptDir(t)
	approval, err := os.ReadFile(filepath.Join(path, "approval"))
	if err != nil || os.WriteFile(filepath.Join(copyPath, "approval"), approval, 0600) != nil {
		t.Fatal("fixture could not copy the synthetic approval")
	}
	copyAttempt, err := OpenAttempt(copyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer copyAttempt.Close()
	if copyAttempt.Spend(binding, now) == nil {
		t.Fatal("copying the approval rearmed it in a different directory")
	}
	start := make(chan struct{})
	wins := make(chan bool, 16)
	var workers sync.WaitGroup
	for i := 0; i < cap(wins); i++ {
		candidate, err := OpenAttempt(path)
		if err != nil {
			t.Fatal(err)
		}
		workers.Go(func() {
			defer candidate.Close()
			<-start
			won := candidate.Spend(binding, now) == nil
			if won && candidate.Record(Result{Status: "synthetic"}) != nil {
				t.Error("winner could not publish the owned receipt")
			}
			wins <- won
		})
	}
	close(start)
	workers.Wait()
	close(wins)
	winners := 0
	for won := range wins {
		if won {
			winners++
		}
	}
	if winners != 1 || stage.Spend(binding, now) == nil {
		t.Fatalf("expected one durable winner, got %d", winners)
	}
}

func TestAttemptDirectoryReplacementCannotReceiveSpentMarker(t *testing.T) {
	parent := attemptDir(t)
	path := filepath.Join(parent, "attempt")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	stage, err := OpenAttempt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.Close()
	binding, now := [32]byte{1}, time.Now()
	if err := stage.Reserve(binding, now); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(parent, "original")
	if os.Rename(path, old) != nil || os.Mkdir(path, 0700) != nil {
		t.Fatal("could not replace synthetic path")
	}
	if stage.Spend(binding, now) == nil {
		t.Fatal("accepted an approval after its directory was replaced")
	}
	for _, dir := range []string{old, path} {
		if _, err := os.Lstat(filepath.Join(dir, "spent")); !os.IsNotExist(err) {
			t.Fatal("unexpected write to replacement or moved directory")
		}
	}
}
