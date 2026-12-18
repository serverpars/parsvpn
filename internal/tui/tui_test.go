package tui

import "testing"

func TestPastedName(t *testing.T) {
	conf := func(endpoint string) string {
		return "[Interface]\nPrivateKey = xKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\nAddress = 10.0.0.2/32\n\n" +
			"[Peer]\nPublicKey = xKaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\nAllowedIPs = 10.0.0.0/24\nEndpoint = " + endpoint + "\n"
	}
	cases := map[string]string{
		conf("vpn.example.com:51820"):  "vpn.example.com",
		conf("203.0.113.7:51820"):      "203.0.113.7",
		conf("[2001:db8::1]:51820"):    "2001-db8--1",
		"not a config":                 "pasted",
	}
	for in, want := range cases {
		if got := pastedName(in); got != want {
			t.Errorf("pastedName: got %q, want %q", got, want)
		}
	}
}
