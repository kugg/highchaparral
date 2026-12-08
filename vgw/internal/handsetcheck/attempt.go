package handsetcheck

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"example.com/ata/voip-gateway/internal/serviceconfig"
)

var errAttempt = errors.New("handset check approval unavailable")

const approvalSize = 8 + sha256.Size

// Attempt retains the original directory for approval, spending and result
// publication. Only the owner can mutate it. A crash or uncertain write
// leaves the exclusive entries in place for reconciliation.
type Attempt struct {
	path  string
	root  *os.Root
	dir   *os.File
	info  os.FileInfo
	spent atomic.Bool
}

func OpenAttempt(path string) (*Attempt, error) {
	uid := uint32(os.Geteuid())
	if !serviceconfig.TrustedAncestors(path, uid) {
		return nil, errAttempt
	}
	info, err := os.Lstat(path)
	if err != nil || !owned(info, true) {
		return nil, errAttempt
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, errAttempt
	}
	dir, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, errAttempt
	}
	a := &Attempt{path: path, root: root, dir: dir, info: info}
	opened, err := dir.Stat()
	if err != nil || !os.SameFile(info, opened) || !a.current() {
		a.Close()
		return nil, errAttempt
	}
	return a, nil
}

func (a *Attempt) Close() { a.dir.Close(); a.root.Close() }

func owned(info os.FileInfo, directory bool) bool {
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || meta.Uid != uint32(os.Geteuid()) || meta.Gid != uint32(os.Getegid()) {
		return false
	}
	if directory {
		return info.IsDir() && info.Mode().Perm() == 0700
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && meta.Nlink == 1
}

func (a *Attempt) current() bool {
	info, err := os.Lstat(a.path)
	return err == nil && owned(info, true) && os.SameFile(a.info, info)
}

// Binding commits the operator's two destinations and the effective trust
// and account configuration. The receipt contains no address or credential.
func Binding(c serviceconfig.Config, route serviceconfig.HandsetRoute, peer *x509.Certificate) [sha256.Size]byte {
	mac := hmac.New(sha256.New, []byte(c.ARIPassword))
	for _, value := range []string{"vgw-handset-check-v1", route.AOR, route.Destination, c.ARIBaseURL, c.ARIUser,
		c.UpstreamHost, c.UpstreamTLSName, strconv.Itoa(int(c.UpstreamPort)), c.UpstreamUsername,
		c.UpstreamPassword, c.BindIPv4, strconv.Itoa(int(c.BindPort)), string(peer.Raw)} {
		// A length prefix prevents two different combinations from sharing a binding.
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = mac.Write(size[:])
		_, _ = io.WriteString(mac, value)
	}
	var out [sha256.Size]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func (a *Attempt) writeOnce(name string, body []byte) error {
	if !a.current() {
		return errAttempt
	}
	f, err := a.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return errAttempt
	}
	defer f.Close()
	if n, err := f.Write(body); n != len(body) || err != nil || f.Sync() != nil || a.dir.Sync() != nil {
		return errAttempt
	}
	info, err := f.Stat()
	named, namedErr := a.root.Lstat(name)
	if err != nil || namedErr != nil || !owned(info, false) || info.Size() != int64(len(body)) ||
		!os.SameFile(info, named) || !a.current() {
		return errAttempt
	}
	return nil
}

func (a *Attempt) Reserve(binding [sha256.Size]byte, now time.Time) error {
	var raw [approvalSize]byte
	binary.BigEndian.PutUint64(raw[:8], uint64(now.Unix()))
	copy(raw[8:], a.approvalTag(binding, raw[:8]))
	return a.writeOnce("approval", raw[:])
}

func (a *Attempt) approvalTag(binding [sha256.Size]byte, created []byte) []byte {
	meta := a.info.Sys().(*syscall.Stat_t) // verified at OpenAttempt
	var id [16]byte
	binary.BigEndian.PutUint64(id[:8], uint64(meta.Dev))
	binary.BigEndian.PutUint64(id[8:], uint64(meta.Ino))
	mac := hmac.New(sha256.New, binding[:])
	_, _ = mac.Write(id[:])
	_, _ = mac.Write(created)
	return mac.Sum(nil)
}

// Spend has exactly one durable winner even if independent processes use
// the same approval. Only that winner may start ARI or provider work.
func (a *Attempt) Spend(binding [sha256.Size]byte, now time.Time) error {
	before, err := a.root.Lstat("approval")
	if err != nil || !owned(before, false) || before.Size() != approvalSize {
		return errAttempt
	}
	f, err := a.root.OpenFile("approval", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errAttempt
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !owned(opened, false) || !os.SameFile(before, opened) {
		return errAttempt
	}
	var raw [approvalSize + 1]byte
	n, err := io.ReadFull(f, raw[:])
	if n != approvalSize || err != io.ErrUnexpectedEOF || !hmac.Equal(raw[8:approvalSize], a.approvalTag(binding, raw[:8])) {
		return errAttempt
	}
	after, err := f.Stat()
	named, namedErr := a.root.Lstat("approval")
	if err != nil || namedErr != nil || !owned(after, false) || !os.SameFile(opened, named) ||
		after.Size() != approvalSize || !after.ModTime().Equal(opened.ModTime()) {
		return errAttempt
	}
	created := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), 0)
	if age := now.Sub(created); age < 0 || age > 15*time.Minute {
		return errAttempt
	}
	if a.writeOnce("spent", nil) != nil {
		return errAttempt
	}
	a.spent.Store(true)
	return nil
}

func (a *Attempt) Record(result Result) error {
	if !a.spent.Load() {
		return errAttempt
	}
	body, err := json.Marshal(result)
	if err != nil {
		return errAttempt
	}
	return a.writeOnce("result.json", append(body, '\n'))
}
