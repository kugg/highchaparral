package serviceconfig

import "testing"

func TestHandsetRouteOnlyAcceptsExactNumericFields(t *testing.T) {
	good := "AOR=52\nDESTINATION=5432\n"
	if route, err := parseHandsetRoute(good); err != nil || route != (HandsetRoute{AOR: "52", Destination: "5432"}) {
		t.Fatal("valid private route unavailable")
	}
	for _, input := range []string{
		"AOR=52/foreign\nDESTINATION=5432\n", "AOR=52\nDESTINATION=sip:foreign\n",
		"AOR=52\r\nDESTINATION=5432\n", good + "DESTINATION=6543\n", "AOR=52\nDESTINATION=5432",
	} {
		if _, err := parseHandsetRoute(input); err == nil {
			t.Fatal("malformed or rebound route accepted")
		}
	}
}
