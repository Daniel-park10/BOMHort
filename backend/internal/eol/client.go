// Package eol reads product lifecycle facts from endoflife.date.
// It is currently used by the local mentorship prototype only.
package eol

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	DefaultBaseURL = "https://endoflife.date"
	maxResponse    = 2 << 20
)

var (
	ErrProductNotFound = errors.New("endoflife.date product not found")
	ErrCycleNotFound   = errors.New("endoflife.date cycle not found")
	productPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

type Client struct {
	baseURL    string
	httpClient *http.Client
	limiter    *ratelimit.TokenBucket
}

type Fact struct {
	Product   string    `json:"product"`
	Cycle     string    `json:"cycle"`
	Status    string    `json:"status"`
	EOASDate  string    `json:"end_of_active_support_date,omitempty"`
	EOLDate   string    `json:"eol_date,omitempty"`
	Latest    string    `json:"latest_version,omitempty"`
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetched_at"`
}

type productResponse struct {
	Result struct {
		Releases []release `json:"releases"`
	} `json:"result"`
}

type release struct {
	Name         string        `json:"name"`
	IsEOL        bool          `json:"isEol"`
	IsEOAS       bool          `json:"isEoas"`
	IsEOES       bool          `json:"isEoes"`
	IsMaintained bool          `json:"isMaintained"`
	EOASFrom     string        `json:"eoasFrom"`
	EOLFrom      string        `json:"eolFrom"`
	Latest       latestRelease `json:"latest"`
}

type latestRelease struct {
	Name string `json:"name"`
}

func NewClient() *Client {
	return NewClientWithBaseURL(DefaultBaseURL)
}

func NewClientWithBaseURL(baseURL string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 20 * time.Second},
		limiter:    ratelimit.NewTokenBucket(1, 2),
	}
}

func (c *Client) Lookup(ctx context.Context, product, cycle string) (Fact, error) {
	if !productPattern.MatchString(product) || cycle == "" || strings.ContainsAny(cycle, "/\\?#") {
		return Fact{}, fmt.Errorf("invalid endoflife.date product or cycle")
	}
	if err := c.limiter.Wait(ctx); err != nil {
		return Fact{}, fmt.Errorf("wait for endoflife.date rate limit: %w", err)
	}
	endpoint := c.baseURL + "/api/v1/products/" + url.PathEscape(product) + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Fact{}, fmt.Errorf("create endoflife.date request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-enrichment-prototype")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Fact{}, fmt.Errorf("request endoflife.date product %s: %w", product, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Fact{}, fmt.Errorf("endoflife.date product %s: %w", product, ErrProductNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return Fact{}, fmt.Errorf("endoflife.date product %s returned HTTP %d", product, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return Fact{}, fmt.Errorf("read endoflife.date product %s: %w", product, err)
	}
	if len(body) > maxResponse {
		return Fact{}, fmt.Errorf("endoflife.date product %s response exceeds %d bytes", product, maxResponse)
	}
	var data productResponse
	if err := json.Unmarshal(body, &data); err != nil {
		return Fact{}, fmt.Errorf("decode endoflife.date product %s: %w", product, err)
	}
	for _, item := range data.Result.Releases {
		if item.Name != cycle {
			continue
		}
		status := "unknown"
		switch {
		case item.IsEOL:
			status = "eol"
		case item.IsEOES:
			// The source's extended-support marker does not by itself tell us
			// whether security fixes continue, so keep the state unknown.
			status = "unknown"
		case item.IsEOAS:
			status = "security-only"
		case item.IsMaintained:
			status = "supported"
		}
		return Fact{
			Product:   product,
			Cycle:     cycle,
			Status:    status,
			EOASDate:  item.EOASFrom,
			EOLDate:   item.EOLFrom,
			Latest:    item.Latest.Name,
			Source:    "endoflife.date",
			FetchedAt: time.Now().UTC(),
		}, nil
	}
	return Fact{}, fmt.Errorf("endoflife.date product %s cycle %s: %w", product, cycle, ErrCycleNotFound)
}

// MapPURLToProductCycle intentionally recognizes only mappings with explicit
// package-type and namespace evidence. Unknown package names stay unmapped.
func MapPURLToProductCycle(purl string) (product, cycle string, ok bool) {
	path, rawQuery, _ := strings.Cut(strings.TrimPrefix(purl, "pkg:"), "?")
	path = strings.TrimSuffix(path, "#")
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", "", false
	}

	if strings.HasPrefix(path, "golang/stdlib@") {
		version := strings.TrimPrefix(path, "golang/stdlib@")
		version = strings.TrimPrefix(strings.TrimPrefix(version, "go"), "v")
		parts := strings.Split(version, ".")
		if len(parts) < 2 || !numeric(parts[0]) || !numeric(parts[1]) {
			return "", "", false
		}
		return "go", parts[0] + "." + parts[1], true
	}

	if strings.HasPrefix(path, "apk/alpine/") {
		packagePath := strings.TrimPrefix(path, "apk/alpine/")
		packageName, _, _ := strings.Cut(packagePath, "@")
		if packageName == "" {
			return "", "", false
		}
		distro := query.Get("distro")
		if !strings.HasPrefix(distro, "alpine-") {
			return "", "", false
		}
		cycle = alpineCycle(strings.TrimPrefix(distro, "alpine-"))
		return "alpine", cycle, cycle != ""
	}

	if strings.HasPrefix(path, "oci/alpine@") {
		cycle = alpineCycle(query.Get("tag"))
		return "alpine", cycle, cycle != ""
	}

	return "", "", false
}

func alpineCycle(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 2 || !numeric(parts[0]) || !numeric(parts[1]) {
		return ""
	}
	return parts[0] + "." + parts[1]
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
