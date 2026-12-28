package serviceconfig

import (
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
)

// CallLine is an explicitly provisioned direct ATA profile. Its password is
// independent of the upstream account. It is never a deployment default.
type CallLine struct {
	Bind, ATA        netip.AddrPort
	User, Password   string
	Codec            string
	Extension        string
	Media            []netip.Addr
	Dial             []string
	RegistrationOnly bool
}

func (CallLine) String() string               { return "vgw call line [redacted]" }
func (CallLine) GoString() string             { return "serviceconfig.CallLine{redacted}" }
func (CallLine) LogValue() slog.Value         { return slog.StringValue("vgw call line [redacted]") }
func (CallLine) MarshalJSON() ([]byte, error) { return nil, reject() }

var digits = regexp.MustCompile(`^[0-9]{2,15}$`)
var linePassword = regexp.MustCompile(`^[!-~]{20,128}$`)

func (c CallLine) Valid() bool {
	lineAddress := func(a netip.AddrPort) bool {
		return a.Addr().Is4() && a.Addr().IsPrivate() && a.Port() != 0
	}
	if !lineAddress(c.Bind) || !lineAddress(c.ATA) || c.Bind.Addr() == c.ATA.Addr() ||
		!digits.MatchString(c.User) || !linePassword.MatchString(c.Password) || !digits.MatchString(c.Extension) ||
		(c.Codec != "pcma" && c.Codec != "pcmu") {
		return false
	}
	if c.RegistrationOnly {
		return len(c.Media) == 0 && len(c.Dial) == 0
	}
	if len(c.Media) == 0 || len(c.Media) > 4 || len(c.Dial) == 0 || len(c.Dial) > 8 {
		return false
	}
	for i, addr := range c.Media {
		if !addr.Is4() || !addr.IsGlobalUnicast() || addr == c.Bind.Addr() || addr == c.ATA.Addr() || slices.Contains(c.Media[:i], addr) {
			return false
		}
	}
	for i, number := range c.Dial {
		if !digits.MatchString(number) || number == c.Extension || slices.Contains(c.Dial[:i], number) {
			return false
		}
	}
	return true
}

func parseCallLine(raw []byte) (CallLine, error) {
	var result CallLine
	text, ok := strings.CutSuffix(string(raw), "\n")
	if !ok || strings.ContainsAny(text, "\r\x00") {
		return CallLine{}, reject()
	}
	keys := []string{"ATA_BIND", "ATA_PEER", "ATA_USER", "ATA_PASSWORD", "ATA_CODEC",
		"PROVIDER_EXTENSION", "PROVIDER_MEDIA_IPV4", "PROVIDER_MEDIA_PROFILE", "DIAL_ALLOW"}
	lines := strings.Split(text, "\n")
	if len(lines) != len(keys) {
		return CallLine{}, reject()
	}
	var values [9]string
	for i, row := range lines {
		value, found := strings.CutPrefix(row, keys[i]+"=")
		if !found || value == "" {
			return CallLine{}, reject()
		}
		values[i] = value
	}
	var err error
	if result.Bind, err = netip.ParseAddrPort(values[0]); err != nil {
		return CallLine{}, reject()
	}
	if result.ATA, err = netip.ParseAddrPort(values[1]); err != nil || values[7] != "sdes-aes128-sha1-80" {
		return CallLine{}, reject()
	}
	result.User, result.Password, result.Codec, result.Extension = values[2], values[3], values[4], values[5]
	if values[6] == "none" && values[8] == "none" {
		result.RegistrationOnly = true
		if !result.Valid() {
			return CallLine{}, reject()
		}
		return result, nil
	}
	for _, value := range strings.Split(values[6], ",") {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return CallLine{}, reject()
		}
		result.Media = append(result.Media, addr)
	}
	result.Dial = strings.Split(values[8], ",")
	if !result.Valid() {
		return CallLine{}, reject()
	}
	return result, nil
}

func ReadCallLine(options RuntimeOptions, path string) (CallLine, error) {
	if !options.Valid() || !validAbs(path) || options.UID != uint32(os.Geteuid()) || options.GID != uint32(os.Getegid()) {
		return CallLine{}, reject()
	}
	raw, err := readProtected(path, options.UID, options.GID, maxBytes)
	if err != nil {
		return CallLine{}, err
	}
	defer clear(raw)
	return parseCallLine(raw)
}
