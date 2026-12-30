package oci

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/weftplane/weftplane-registry/internal/spec"
)

// Harbor is the Harbor adapter: OCI distribution traffic plus Harbor API
// v2.0 tag deletion. Harbor API repository names are double-escaped.
type Harbor struct {
	*Distribution
	baseAPI  string
	username string
	password string
}

func NewHarbor(baseURL, username, password string) *Harbor {
	trimmed := strings.TrimSuffix(baseURL, "/")
	return &Harbor{
		Distribution: NewDistribution(trimmed, username, password),
		baseAPI:      trimmed + "/api/v2.0",
		username:     username,
		password:     password,
	}
}

// DeleteTag deletes a channel tag through Harbor API v2.0. Version tags are
// immutable and refused before any API call.
func (h *Harbor) DeleteTag(ctx context.Context, repo, tag string) error {
	if err := spec.ValidateTag(tag); err != nil {
		return err
	}
	if strings.HasPrefix(tag, "v") {
		return errors.New("version tags are immutable")
	}
	project, rest, ok := strings.Cut(repo, "/")
	if !ok || project == "" || rest == "" {
		return fmt.Errorf("harbor repo %q must include project/name", repo)
	}
	endpoint := h.baseAPI + "/projects/" + url.PathEscape(project) +
		"/repositories/" + url.PathEscape(url.PathEscape(rest)) +
		"/artifacts/" + url.PathEscape(tag) + "/tags/" + url.PathEscape(tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	if h.username != "" && h.password != "" {
		req.SetBasicAuth(h.username, h.password)
	}
	resp, err := h.Distribution.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return fmt.Errorf("harbor tag delete returned %d", resp.StatusCode)
	}
}
