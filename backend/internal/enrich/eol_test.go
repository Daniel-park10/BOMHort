package enrich

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCycleFor(t *testing.T) {
	cycles := []string{"3", "3.12", "3.13", "22", "22.04", "1.24"}
	cases := map[string]string{
		"3.12.4":   "3.12",
		"3.13":     "3.13",
		"22.11.0":  "22",
		"22.04":    "22.04",
		"v1.24.3":  "1.24",
		"go1.24.3": "1.24",
		"3.9.1":    "3",
	}
	for v, want := range cases {
		if got, ok := CycleFor(v, cycles); !ok || got != want {
			t.Errorf("CycleFor(%q) = %q %v, want %q", v, got, ok, want)
		}
	}
	if got, ok := CycleFor("31.0", cycles); ok {
		t.Errorf("31.0 must not match cycle 3, got %q", got)
	}
}

func TestMapperDistroAndPURLRules(t *testing.T) {
	m, err := NewEOLMapper("")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		purl, product, version string
	}{
		{"pkg:deb/debian/openssl@3.0.11?distro=debian-12.7", "debian", "12.7"},
		{"pkg:apk/alpine/musl@1.2.4?arch=x86_64&distro=alpine-3.19.1", "alpine-linux", "3.19.1"},
		{"pkg:apk/alpine/curl@8.7.1-r0?distro=3.20.0", "alpine-linux", "3.20.0"},
		{"pkg:rpm/rocky-linux/bash@5.1?distro=rocky-linux-9.3", "rocky-linux", "9.3"},
		{"pkg:deb/ubuntu/libc6@2.35?distro=ubuntu-22.04", "ubuntu", "22.04"},
		{"pkg:golang/stdlib@go1.22.3", "go", "go1.22.3"},
		{"pkg:npm/%40angular/core@17.3.1", "angular", "17.3.1"},
		{"pkg:maven/org.springframework.boot/spring-boot@3.2.1", "spring-boot", "3.2.1"},
	}
	for _, c := range cases {
		got, ok := m.Match(c.purl)
		if !ok || got.Product != c.product || got.Version != c.version {
			t.Errorf("Match(%q) = %+v %v, want %s %s", c.purl, got, ok, c.product, c.version)
		}
	}
	for _, p := range []string{"pkg:npm/lodash@4.17.21", "pkg:deb/debian/openssl@3.0.11", "not a purl"} {
		if got, ok := m.Match(p); ok {
			t.Errorf("Match(%q) = %+v, want no mapping", p, got)
		}
	}
}

func TestMapperOverridesAndImageTags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "eol-products.json")
	if err := os.WriteFile(path, []byte(`[{"purl":"pkg:npm/my-framework","product":"my-framework"},{"purl":"pkg:npm/@angular/core","product":"angular-lts"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := NewEOLMapper(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := m.Match("pkg:npm/my-framework@2.1.0"); !ok || got.Product != "my-framework" {
		t.Errorf("override not applied: %+v", got)
	}
	if got, _ := m.Match("pkg:npm/%40angular/core@17.0.0"); got.Product != "angular-lts" {
		t.Errorf("operator rules must win over built-in rules, got %+v", got)
	}
	// An image root: the version is in the tag, the PURL version is a digest.
	img := "pkg:oci/python@sha256%3Aabc?repository_url=index.docker.io/library/python&tag=3.12-slim"
	if got, ok := m.Match(img); !ok || got.Product != "python" || got.Version != "3.12-slim" {
		t.Errorf("image tag not used: %+v %v", got, ok)
	}
	if c, ok := CycleFor("3.12-slim", []string{"3.12", "3.13"}); !ok || c != "3.12" {
		t.Errorf("tag suffix not handled: %q", c)
	}

	if err := os.WriteFile(path, []byte(`[{"purl":"pkg:npm/x","distro":"debian","product":"x"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewEOLMapper(path); err == nil {
		t.Error("a rule with both purl and distro must be rejected")
	}
}
func TestEOLStatus(t *testing.T) {
	cases := []struct {
		r    eolRelease
		want string
	}{
		{eolRelease{IsEol: true, IsMaintained: true}, EOLEnded},
		{eolRelease{IsEoas: true, IsMaintained: true}, EOLSecurityOnly},
		{eolRelease{IsMaintained: true}, EOLSupported},
		{eolRelease{IsEoas: true}, EOLUnknown},
		{eolRelease{}, EOLUnknown},
	}
	for _, c := range cases {
		if got := eolStatus(c.r); got != c.want {
			t.Errorf("eolStatus(%+v) = %s, want %s", c.r, got, c.want)
		}
	}
}

func TestPackageFromPURLGemsAndRanges(t *testing.T) {
	ref, ok := PackageFromPURL("pkg:gem/rack-cors@3.0.0")
	if !ok || ref.System != "RUBYGEMS" || ref.Name != "rack-cors" || ref.Version != "3.0.0" || ref.LatestSubject() != "rubygems/rack-cors" {
		t.Fatalf("gem = %+v %v", ref, ok)
	}
	for _, p := range []string{"pkg:gem/rails", "pkg:gem/rails@~>7.1"} {
		if _, ok := PackageFromPURL(p); ok {
			t.Errorf("%s must not map without an exact version", p)
		}
	}
	if r := unmappedReason("pkg:pypi/rich"); r != ReasonNoVersion {
		t.Errorf("versionless pypi reason = %q", r)
	}
	if r := unmappedReason("pkg:githubactions/actions/checkout@v4"); r != ReasonUnsupported {
		t.Errorf("githubactions reason = %q", r)
	}
}
