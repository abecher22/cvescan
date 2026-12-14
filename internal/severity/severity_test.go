package severity

import "testing"

func TestFromScore(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{10.0, "CRITICAL"},
		{9.0, "CRITICAL"},
		{8.9, "HIGH"},
		{7.0, "HIGH"},
		{6.9, "MEDIUM"},
		{4.0, "MEDIUM"},
		{3.9, "LOW"},
		{0.1, "LOW"},
		{0, "NONE"},
		{-1, "NONE"},
	}
	for _, c := range cases {
		if got := FromScore(c.score); got != c.want {
			t.Errorf("FromScore(%v) = %q, want %q", c.score, got, c.want)
		}
	}
}

func TestRank(t *testing.T) {
	cases := []struct {
		label string
		want  int
	}{
		{"CRITICAL", 4},
		{"critical", 4},
		{"HIGH", 3},
		{"Medium", 2},
		{"low", 1},
		{"NONE", 0},
		{"", 0},
		{"WEIRD", 0},
	}
	for _, c := range cases {
		if got := Rank(c.label); got != c.want {
			t.Errorf("Rank(%q) = %d, want %d", c.label, got, c.want)
		}
	}
}
