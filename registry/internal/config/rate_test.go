package config

import "testing"

func TestParseWriteRate(t *testing.T) {
	if got := parseWriteRate(""); got != 60 {
		t.Fatalf("default %d", got)
	}
	if got := parseWriteRate("0"); got != 0 {
		t.Fatalf("zero %d", got)
	}
	if got := parseWriteRate("120"); got != 120 {
		t.Fatalf("custom %d", got)
	}
	if got := parseWriteRate("bad"); got != 60 {
		t.Fatalf("invalid %d", got)
	}
}

func TestParseTrustedProxy(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"", false},
		{"false", false},
		{"FALSE", false},
		{"0", false},
		{"no", false},
		{"true", true},
		{"TRUE", true},
		{"1", true},
		{"yes", true},
		{"Yes", true},
		{" maybe ", false},
	} {
		if got := parseTrustedProxy(tc.in); got != tc.want {
			t.Fatalf("parseTrustedProxy(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
