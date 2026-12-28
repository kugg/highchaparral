package direct

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"sync"
	"time"

	"github.com/icholy/digest"
)

// One fixed ATA per listener. A new challenge never invalidates a live lease.
type registrar struct {
	mu       sync.Mutex
	user     string
	password string
	nonce    string
	deadline time.Time
	until    time.Time
}

// LineRegistration supplies the same fixed-endpoint registration lease to
// the persistent calling service. A lease is not authority to originate a call.
type LineRegistration struct{ reg registrar }

func NewLineRegistration(user, password string) *LineRegistration {
	return &LineRegistration{reg: registrar{user: user, password: password}}
}

func (l *LineRegistration) Active(now time.Time) bool { return l.reg.active(now) }

const realm = "vgw"

func challenge(nonce string) *digest.Challenge {
	return &digest.Challenge{Realm: realm, Nonce: nonce, Algorithm: "MD5", QOP: []string{"auth"}}
}

func (r *registrar) issue(now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var buf [24]byte
	rand.Read(buf[:])
	r.nonce = hex.EncodeToString(buf[:])
	r.deadline = now.Add(30 * time.Second)
	return challenge(r.nonce).String()
}

func (r *registrar) active(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return now.Before(r.until)
}

// Authenticate and commit under one lock so concurrent replays cannot renew.
func (r *registrar) register(now time.Time, uri, header string, seconds int) bool {
	if seconds < 0 || seconds > 60 || len(header) > 1<<10 || uri == "" {
		return false
	}
	c, err := digest.ParseCredentials(header)
	if err != nil || c.Username != r.user || c.Realm != realm || c.URI != uri ||
		c.QOP != "auth" || c.Nc != 1 || c.Cnonce == "" || c.Userhash ||
		(c.Algorithm != "" && c.Algorithm != "MD5") {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nonce == "" || c.Nonce != r.nonce || !now.Before(r.deadline) {
		return false
	}
	want, err := digest.Digest(challenge(r.nonce), digest.Options{
		Method: "REGISTER", URI: uri, Username: r.user, Password: r.password, Count: 1, Cnonce: c.Cnonce,
	})
	if err != nil || subtle.ConstantTimeCompare([]byte(c.Response), []byte(want.Response)) != 1 {
		return false
	}
	r.nonce = ""
	r.until = now.Add(time.Duration(seconds) * time.Second)
	return true
}
