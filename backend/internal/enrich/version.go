package enrich

import (
	"strconv"
	"strings"
)

// Distance classes for SignalLatest. The numbers match the column
// encoding proposed in #509 (0 current, 1 patch, 2 minor, 3 major,
// 255 unknown) so a later storage change keeps the meaning.
type Distance uint8

const (
	DistanceCurrent Distance = 0
	DistancePatch   Distance = 1
	DistanceMinor   Distance = 2
	DistanceMajor   Distance = 3
	DistanceUnknown Distance = 255
)

// String is the name used in the API.
func (d Distance) String() string {
	switch d {
	case DistanceCurrent:
		return "current"
	case DistancePatch:
		return "patch"
	case DistanceMinor:
		return "minor"
	case DistanceMajor:
		return "major"
	}
	return "unknown"
}

// ParseDistance reads the API name back, for ?outdated= filters.
func ParseDistance(s string) (Distance, bool) {
	switch s {
	case "current":
		return DistanceCurrent, true
	case "patch":
		return DistancePatch, true
	case "minor":
		return DistanceMinor, true
	case "major":
		return DistanceMajor, true
	case "unknown":
		return DistanceUnknown, true
	}
	return DistanceUnknown, false
}

// version is a release number reduced to its numeric parts. Only versions
// that start with a number are understood; anything else is not compared.
type version struct {
	parts      []int
	prerelease bool
}

// releaseQualifiers are suffixes that still mean a final release (Maven
// "1.2.3.Final", Spring "5.3.9.RELEASE", build metadata "+build").
var releaseQualifiers = map[string]bool{"final": true, "release": true, "ga": true}

// parseVersion reads "1.2.3", "v1.2.3", "1.2", "4.0.0.Final", Go
// pseudo-versions and PEP 440 / SemVer pre-releases. ok is false for
// anything without a leading number (dates, git hashes, "latest").
func parseVersion(raw string) (version, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if i := strings.IndexByte(s, '+'); i >= 0 { // build metadata never orders
		s = s[:i]
	}
	// Debian/RPM epochs ("1:2.3") are not comparable across sources.
	if strings.Contains(s, ":") {
		return version{}, false
	}
	var v version
	rest := s
	for {
		n := 0
		for n < len(rest) && rest[n] >= '0' && rest[n] <= '9' {
			n++
		}
		if n == 0 {
			break
		}
		num, err := strconv.Atoi(rest[:n])
		if err != nil {
			return version{}, false
		}
		v.parts = append(v.parts, num)
		rest = rest[n:]
		if len(rest) > 1 && rest[0] == '.' && rest[1] >= '0' && rest[1] <= '9' {
			rest = rest[1:]
			continue
		}
		break
	}
	if len(v.parts) == 0 {
		return version{}, false
	}
	if rest != "" {
		tail := strings.ToLower(strings.TrimLeft(rest, ".-_"))
		if !releaseQualifiers[tail] {
			v.prerelease = true
		}
	}
	return v, true
}

func (v version) part(i int) int {
	if i < len(v.parts) {
		return v.parts[i]
	}
	return 0
}

func compareVersions(a, b version) int {
	n := max(len(a.parts), len(b.parts))
	for i := 0; i < n; i++ {
		if d := a.part(i) - b.part(i); d != 0 {
			if d < 0 {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.prerelease && !b.prerelease:
		return -1
	case !a.prerelease && b.prerelease:
		return 1
	}
	return 0
}

// Compare tells how far installed is behind latest. It never guesses: an
// unparsable version, or an installed version newer than the source's
// latest (a pre-release, a private build), is DistanceUnknown.
func Compare(installed, latest string) Distance {
	a, ok1 := parseVersion(installed)
	b, ok2 := parseVersion(latest)
	if !ok1 || !ok2 {
		return DistanceUnknown
	}
	switch c := compareVersions(a, b); {
	case c == 0:
		return DistanceCurrent
	case c > 0:
		return DistanceUnknown
	}
	switch {
	case a.part(0) != b.part(0):
		return DistanceMajor
	case a.part(1) != b.part(1):
		return DistanceMinor
	}
	return DistancePatch
}

// stable reports whether raw is a parsable final release.
func stable(raw string) bool {
	v, ok := parseVersion(raw)
	return ok && !v.prerelease
}

// greatestStable returns the highest final release in versions.
func greatestStable(versions []string) (string, bool) {
	best, found := "", false
	var bestV version
	for _, raw := range versions {
		v, ok := parseVersion(raw)
		if !ok || v.prerelease {
			continue
		}
		if !found || compareVersions(v, bestV) > 0 {
			best, bestV, found = raw, v, true
		}
	}
	return best, found
}
