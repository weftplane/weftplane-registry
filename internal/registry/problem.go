package registry

import (
	"encoding/json"
	"net/http"
)

// Problem type URIs under https://weftplane.io/problems/registry/ (§5.2).
const (
	problemBase          = "https://weftplane.io/problems/registry/"
	PUnauthenticated     = problemBase + "unauthenticated"
	PForbidden           = problemBase + "forbidden"
	PNotFound            = problemBase + "not-found"
	PVersionConflict     = problemBase + "version-conflict"
	PIdempotencyConflict = problemBase + "idempotency-conflict"
	PTombstoned          = problemBase + "tombstoned"
	PValidationFailed    = problemBase + "validation-failed"
	PPolicyPending       = problemBase + "policy-pending"
	PQuotaExceeded       = problemBase + "quota-exceeded"
	PBackendDown         = problemBase + "backend-unavailable"
	PStrictSchema        = problemBase + "strict-schema"
	PSessionState        = problemBase + "session-state"
	PSessionExpired      = problemBase + "session-expired"
	PMethod              = problemBase + "method-not-allowed"
	PInternal            = problemBase + "internal"
)

var titles = map[string]string{
	PUnauthenticated:     "Unauthenticated",
	PForbidden:           "Forbidden",
	PNotFound:            "Not Found",
	PVersionConflict:     "Version Conflict",
	PIdempotencyConflict: "Idempotency Conflict",
	PTombstoned:          "Tombstoned",
	PValidationFailed:    "Validation Failed",
	PPolicyPending:       "Policy Pending",
	PQuotaExceeded:       "Quota Exceeded",
	PBackendDown:         "Backend Unavailable",
	PStrictSchema:        "Strict Schema Violation",
	PSessionState:        "Session State",
	PSessionExpired:      "Session Expired",
	PMethod:              "Method Not Allowed",
	PInternal:            "Internal Error",
}

// writeProblem emits an RFC 9457 problem+json response. Extensions (e.g. the
// existing digest for 409, the quota key for 429) ride at the top level.
func writeProblem(w http.ResponseWriter, status int, slug, detail string, ext map[string]any) {
	body := map[string]any{
		"type":   slug,
		"title":  titles[slug],
		"status": status,
		"detail": detail,
	}
	if ext != nil {
		for k, v := range ext {
			if _, taken := body[k]; !taken {
				body[k] = v
			}
		}
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
