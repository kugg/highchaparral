package direct

import (
	"testing"
	"time"

	"github.com/icholy/digest"
)

const testURI = "sip:192.168.1.1"

func sign(t *testing.T, header, password string) string {
	t.Helper()
	c, err := digest.ParseChallenge(header)
	if err != nil {
		t.Fatal(err)
	}
	response, err := digest.Digest(c, digest.Options{
		Method: "REGISTER", URI: testURI, Username: "101", Password: password, Count: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	return response.String()
}

// TestSyntheticRegistrationLifetime checks VGW policy with generated inputs, independent of ATA model.
func TestSyntheticRegistrationLifetime(t *testing.T) {
	t.Parallel()
	r := registrar{user: "101", password: "synthetic"}
	now := time.Unix(100, 0)
	auth := sign(t, r.issue(now), r.password)
	if r.active(now) || !r.register(now, testURI, auth, 60) || !r.active(now) ||
		r.register(now, testURI, auth, 0) || r.active(now.Add(time.Minute)) {
		t.Fatal("initial registration, replay or expiry")
	}
	next := now.Add(45 * time.Second)
	if !r.register(next, testURI, sign(t, r.issue(next), r.password), 60) || !r.active(now.Add(time.Minute)) {
		t.Fatal("renewal")
	}
	if !r.register(next, testURI, sign(t, r.issue(next), r.password), 0) || r.active(next) {
		t.Fatal("removal")
	}
}

// TestSyntheticDeniedRegistration checks VGW policy with generated inputs, independent of ATA model.
func TestSyntheticDeniedRegistration(t *testing.T) {
	t.Parallel()
	r := registrar{user: "101", password: "synthetic"}
	now := time.Unix(100, 0)
	h := r.issue(now)
	auth := sign(t, h, r.password)
	if r.register(now, testURI, sign(t, h, "wrong"), 60) ||
		r.register(now, testURI+":5060", auth, 60) ||
		r.register(now.Add(30*time.Second), testURI, auth, 60) || r.active(now) {
		t.Fatal("invalid credentials, URI or expired challenge accepted")
	}
}
