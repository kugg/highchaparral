package serviceconfig

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type HandsetRoute struct {
	AOR, Destination string
}

var checkAOR = regexp.MustCompile(`^[0-9]{2,12}$`)
var checkDestination = regexp.MustCompile(`^[0-9]{2,5}$`)

// ReadHandsetRoute loads a separate operator-owned diagnostic route without
// changing the daemon's config schema or accepting a caller-provided URI.
func ReadHandsetRoute(options RuntimeOptions, path string) (HandsetRoute, error) {
	if !options.Valid() || options.UID != uint32(os.Geteuid()) || options.GID != uint32(os.Getegid()) {
		return HandsetRoute{}, reject()
	}
	if path == "" {
		path = filepath.Join(filepath.Dir(options.ConfigPath), "handset-route")
	}
	if !validAbs(path) {
		return HandsetRoute{}, reject()
	}
	raw, err := readProtected(path, options.UID, options.GID, 64)
	if err != nil {
		return HandsetRoute{}, err
	}
	return parseHandsetRoute(string(raw))
}

func parseHandsetRoute(raw string) (HandsetRoute, error) {
	first, rest, ok := strings.Cut(raw, "\n")
	aor, aok := strings.CutPrefix(first, "AOR=")
	dial, dok := strings.CutPrefix(rest, "DESTINATION=")
	dest, end := strings.CutSuffix(dial, "\n")
	if !ok || !aok || !dok || !end || !checkAOR.MatchString(aor) || !checkDestination.MatchString(dest) {
		return HandsetRoute{}, reject()
	}
	return HandsetRoute{AOR: aor, Destination: dest}, nil
}
