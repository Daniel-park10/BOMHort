package enrich

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		installed, latest string
		want              Distance
	}{
		{"4.17.21", "4.17.21", DistanceCurrent},
		{"v1.2.3", "1.2.3", DistanceCurrent},
		{"4.17.15", "4.17.21", DistancePatch},
		{"4.16.0", "4.17.21", DistanceMinor},
		{"3.10.1", "4.17.21", DistanceMajor},
		{"1.2", "1.2.1", DistancePatch},
		{"5.3.9.RELEASE", "6.1.0", DistanceMajor},
		{"2.0.0-rc.1", "2.0.0", DistancePatch},
		{"1.0.0", "1.0.0.Final", DistanceCurrent},
		{"1.2.3.4", "1.2.3.5", DistancePatch},
		// newer than the source: a pre-release or private build, never "current"
		{"5.0.0", "4.17.21", DistanceUnknown},
		// not comparable
		{"latest", "1.0.0", DistanceUnknown},
		{"1:2.3-1", "2.4", DistanceUnknown},
		{"", "1.0.0", DistanceUnknown},
		{"1.0.0", "", DistanceUnknown},
		{"abc123", "1.0.0", DistanceUnknown},
	}
	for _, c := range cases {
		if got := Compare(c.installed, c.latest); got != c.want {
			t.Errorf("Compare(%q, %q) = %s, want %s", c.installed, c.latest, got, c.want)
		}
	}
}

func TestGreatestStable(t *testing.T) {
	got, ok := greatestStable([]string{"1.0.0", "2.0.0-beta.1", "1.10.0", "1.9.9", "nightly"})
	if !ok || got != "1.10.0" {
		t.Fatalf("greatestStable = %q %v, want 1.10.0", got, ok)
	}
	if _, ok := greatestStable([]string{"2.0.0rc1", "next"}); ok {
		t.Fatal("pre-releases only must not produce a latest version")
	}
}

func TestParseDistance(t *testing.T) {
	for _, d := range []Distance{DistanceCurrent, DistancePatch, DistanceMinor, DistanceMajor, DistanceUnknown} {
		back, ok := ParseDistance(d.String())
		if !ok || back != d {
			t.Errorf("round trip %s failed", d)
		}
	}
	if _, ok := ParseDistance("huge"); ok {
		t.Error("unknown name accepted")
	}
}
