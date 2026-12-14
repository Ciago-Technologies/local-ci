package hermetic

import "testing"

func TestBatchD_NilAndNegativeGuards(t *testing.T) {
	if got := LogTail("a\nb\nc", -1); got != "" {
		t.Errorf("LogTail negative = %q, want empty", got)
	}
	if got := LogTail("", 5); got != "" {
		t.Errorf("LogTail empty = %q", got)
	}
	if got := LogTail("a\nb\nc", 2); got != "b\nc\n" {
		t.Errorf("LogTail = %q", got)
	}
	if got := shortStr("abcdef", -3); got != "" {
		t.Errorf("shortStr negative = %q, want empty", got)
	}
	if got := shortStr("", 12); got != "(none)" {
		t.Errorf("shortStr empty = %q", got)
	}
}
