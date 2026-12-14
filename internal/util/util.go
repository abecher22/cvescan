// Package util holds the small helpers the packages share: text truncation
// and context-aware sleeping.
package util

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"
)

// Truncate shortens s to at most n bytes, cutting on a UTF-8 rune boundary
// so the ellipsis never follows a broken rune. It appends "…" only when it
// cuts.
func Truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return cutAt(s, n) + "…"
}

// TruncateWords is Truncate that prefers a word boundary: when the last
// space within the first n bytes sits in the second half of the window, the
// cut lands on that space instead of mid-word.
func TruncateWords(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndex(s[:n], " ")
	if cut < n/2 {
		cut = n
	}
	return cutAt(s, cut) + "…"
}

// cutAt shortens s to n bytes, backing off to a rune boundary.
func cutAt(s string, n int) string {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SleepCtx waits for d, or until ctx is done — whichever comes first. It
// returns ctx.Err() when the wait ended with the context, nil after a full
// sleep, and treats a non-positive d as an immediate wait.
func SleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
