// Package enrich adds facts from outside sources to the packages BOMHort
// already knows: the latest upstream version, publication status and the
// support lifecycle of runtimes, frameworks and base images.
//
// Every fact records where it came from, when it was fetched and when it
// expires. A source that is offline, disabled, rate limited or simply
// failing never produces a guess: the package reads as "not evaluated",
// which is a different answer from "the source says there is nothing".
package enrich

import "time"

// Signal names one kind of fact.
type Signal string

const (
	// SignalLatest is the newest release of a package (#509). Subject:
	// "<system>/<name>", for example "npm/lodash".
	SignalLatest Signal = "latest_version"
	// SignalRelease describes one published version: publication date and
	// deprecation (#529). Subject: "<system>/<name>@<version>".
	SignalRelease Signal = "release"
	// SignalEOL is the support lifecycle of one product cycle (#510).
	// Subject: "<product>@<cycle>", for example "python@3.12".
	SignalEOL Signal = "eol"
)

// State says how much a fact can be trusted.
type State string

const (
	// StateOK means the source answered and the value is set.
	StateOK State = "ok"
	// StateNotFound means the source answered and knows nothing about the
	// subject. This is a definite answer and is cached like StateOK.
	StateNotFound State = "not_found"
	// StateNotEvaluated means nobody asked the source yet, or asking failed:
	// offline mode, a disabled source, a timeout, a 5xx, no mapping. It is
	// never stored, so the next refresh asks again.
	StateNotEvaluated State = "not_evaluated"
)

// Detail keys used by the sources.
const (
	DetailPublishedAt      = "published_at"
	DetailDeprecatedReason = "deprecated_reason"
	DetailIsDefault        = "is_default"
	DetailEOLDate          = "eol_date"
	DetailSupportEnd       = "support_end"
	DetailCycleLatest      = "cycle_latest"
	DetailLTS              = "lts"
	DetailMatchedBy        = "matched_by"
)

// Release status values (Fact.Value for SignalRelease).
const (
	ReleaseOK         = "ok"
	ReleaseDeprecated = "deprecated"
)

// EOL status values (Fact.Value for SignalEOL).
const (
	EOLSupported    = "supported"
	EOLSecurityOnly = "security-only"
	EOLEnded        = "eol"
	EOLUnknown      = "unknown"
)

// Fact is one answer from one source about one subject.
type Fact struct {
	Signal    Signal            `json:"signal"`
	Subject   string            `json:"subject"`
	State     State             `json:"state"`
	Source    string            `json:"source,omitempty"`
	Value     string            `json:"value,omitempty"`
	Detail    map[string]string `json:"detail,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	FetchedAt time.Time         `json:"fetched_at,omitempty"`
	ExpiresAt time.Time         `json:"expires_at,omitempty"`
}

// Definite reports whether the fact is a real answer from a source and may
// be cached. Failures and "not asked yet" are never definite (#481).
func (f Fact) Definite() bool {
	return f.State == StateOK || f.State == StateNotFound
}

// Fresh reports whether a definite fact is still valid at now.
func (f Fact) Fresh(now time.Time) bool {
	return f.Definite() && now.Before(f.ExpiresAt)
}

// NotEvaluated builds the placeholder for a subject nobody could answer.
func NotEvaluated(signal Signal, subject, source, reason string) Fact {
	return Fact{Signal: signal, Subject: subject, State: StateNotEvaluated, Source: source, Reason: reason}
}

// Reasons for StateNotEvaluated and StateNotFound.
const (
	ReasonOffline       = "offline mode"
	ReasonDisabled      = "source disabled"
	ReasonUnsupported   = "ecosystem not covered by the source"
	ReasonNoMapping     = "no lifecycle product mapped"
	ReasonNoVersion     = "package has no comparable version"
	ReasonPending       = "not fetched yet"
	ReasonUnavailable   = "source unavailable"
	ReasonBudget        = "refresh budget exhausted"
	ReasonUnknownPkg    = "package unknown to the source"
	ReasonUnknownCycle  = "cycle unknown to the source"
	ReasonVersionAbsent = "version not listed by the source"
)
