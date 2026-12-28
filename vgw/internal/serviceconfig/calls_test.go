package serviceconfig

import (
	"strings"
	"testing"
)

func TestPersistentCallLineRequiresAnExplicitBoundedPolicy(t *testing.T) {
	const valid = `ATA_BIND=192.168.10.1:5060
ATA_PEER=192.168.10.2:5060
ATA_USER=1001
ATA_PASSWORD=synthetic-fixture-only-phrase
ATA_CODEC=pcmu
PROVIDER_EXTENSION=2001
PROVIDER_MEDIA_IPV4=192.0.2.30,192.0.2.31
PROVIDER_MEDIA_PROFILE=sdes-aes128-sha1-80
DIAL_ALLOW=2002,2003
`
	cfg, err := parseCallLine([]byte(valid))
	if err != nil || cfg.Extension != "2001" || cfg.Codec != "pcmu" || len(cfg.Media) != 2 || len(cfg.Dial) != 2 {
		t.Fatal("the explicit call policy was not loaded")
	}
	for _, variant := range []struct{ field, value, replacement string }{
		{"profile", "sdes-aes128-sha1-80", "rtp"},
		{"dial", "2002,2003", "2002,*"},
		{"own number", "2002,2003", "2001,2003"},
		{"binding", "192.168.10.2:5060", "192.0.2.40:5060"},
		{"media", "192.0.2.30,192.0.2.31", "192.168.10.2"},
	} {
		t.Run(variant.field, func(t *testing.T) {
			if _, err := parseCallLine([]byte(strings.Replace(valid, variant.value, variant.replacement, 1))); err == nil {
				t.Fatal("out-of-policy call line was accepted")
			}
		})
	}
}
