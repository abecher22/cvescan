package util

import (
	"context"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTruncate(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		{"exactly ten", 11, "exactly ten"},
		{"0123456789abc", 5, "01234…"},
		{"  padded  ", 20, "padded"},
		// The cut backs off to a rune boundary: a multi-byte rune straddling
		// the limit is dropped whole, never split. "héllo wörld" is 14 bytes;
		// byte 6 is the space, so the cut lands cleanly after "héllo".
		{"héllo wörld", 6, "héllo…"},
		// A cut in the middle of a rune: byte 2 is the second byte of "é",
		// so the cut backs off to byte 1 and drops the rune whole.
		{"héllo", 2, "h…"},
		// An empty result is still a valid truncation.
		{"abc", 0, "…"},
	}
	for _, c := range cases {
		if got := Truncate(c.in, c.n); got != c.want {
			t.Errorf("Truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestTruncateNeverSplitsRunes(t *testing.T) {
	// Every cut of a string of multi-byte runes must leave valid UTF-8.
	in := strings.Repeat("é", 50)
	for n := 0; n <= len(in); n++ {
		if got := Truncate(in, n); !utf8.ValidString(got) {
			t.Fatalf("Truncate(%q, %d) is not valid UTF-8: %q", in, n, got)
		}
	}
}

func TestTruncateWords(t *testing.T) {
	cases := []struct {
		in   string
		n    int
		want string
	}{
		{"short", 10, "short"},
		// The last space within the window sits in its second half, so the
		// cut lands on the word boundary ("the quick brown" is 15 bytes).
		{"the quick brown fox jumps", 16, "the quick brown…"},
		// A space only in the first half of the window: the cut is the
		// window itself, mid-word.
		{"ab cdefghijklmnop", 10, "ab cdefghi…"},
		{"  padded text  ", 40, "padded text"},
	}
	for _, c := range cases {
		if got := TruncateWords(c.in, c.n); got != c.want {
			t.Errorf("TruncateWords(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}

func TestSleepCtx(t *testing.T) {
	// A full sleep returns nil.
	if err := SleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("SleepCtx = %v, want nil", err)
	}
	// A non-positive duration is an immediate wait.
	if err := SleepCtx(context.Background(), 0); err != nil {
		t.Fatalf("SleepCtx(0) = %v, want nil", err)
	}
	// A cancelled context ends the wait with its error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SleepCtx(ctx, time.Hour); err == nil {
		t.Fatal("SleepCtx on a cancelled context should error")
	}
	// A context done mid-sleep ends the wait early.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel2()
	if err := SleepCtx(ctx2, time.Hour); err == nil {
		t.Fatal("SleepCtx should report the context error")
	}
}
