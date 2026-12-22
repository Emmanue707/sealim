package hexutil_test

import (
	"testing"

	"github.com/Emmanue707/sealim/registry/internal/hexutil"
)

func TestDecodeFixedLower(t *testing.T) {
	raw, lower, err := hexutil.DecodeFixedLower("Aa", 1)
	if err != nil || lower != "aa" || len(raw) != 1 || raw[0] != 0xaa {
		t.Fatalf("decode %#v %q err %v", raw, lower, err)
	}
	if _, _, err := hexutil.DecodeFixedLower("abc", 1); err == nil {
		t.Fatal("wrong length should fail")
	}
	if _, _, err := hexutil.DecodeFixedLower("zz", 1); err == nil {
		t.Fatal("non-hex should fail")
	}
}
