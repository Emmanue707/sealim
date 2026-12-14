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
