package tool

import "testing"

func TestRuneSafeHelpers(t *testing.T) {
	// "日" is 3 bytes: E6 97 A5.
	s := "a日b"
	for max, want := range map[int]string{0: "", 1: "a", 2: "a", 3: "a", 4: "a日", 5: "a日b", 9: "a日b"} {
		if got := s[:runeSafeLen(s, max)]; got != want {
			t.Errorf("runeSafeLen(%q, %d) cut to %q, want %q", s, max, got, want)
		}
	}
	if got := runeSafeStart(s); got != 0 {
		t.Errorf("runeSafeStart on an aligned string = %d, want 0", got)
	}
	// Slice into the middle of 日: two continuation bytes must be skipped.
	mid := s[2:]
	if got := runeSafeStart(mid); got != 2 {
		t.Errorf("runeSafeStart(%q) = %d, want 2", mid, got)
	}
	if got := mid[runeSafeStart(mid):]; got != "b" {
		t.Errorf("aligned tail = %q, want %q", got, "b")
	}
	// Byte-slice instantiation must behave identically.
	if got := runeSafeLen([]byte(s), 4); got != 4 {
		t.Errorf("runeSafeLen([]byte) = %d, want 4", got)
	}
}
