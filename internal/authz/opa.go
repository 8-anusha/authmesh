// Package authz asks Open Policy Agent for authorization decisions.
// It FAILS CLOSED: any error talking to OPA results in a denial.
package authz

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/your-username/authmesh/internal/audit"
	"github.com/your-username/authmesh/internal/auth"
)

type Resource struct {
	Environment string `json:"environment,omitempty"`
	Type        string `json:"type,omitempty"` // e.g. "users" for user-management APIs
}

type Input struct {
	User     auth.User `json:"user"`
	Action   string    `json:"action"`
	Resource Resource  `json:"resource"`
}

type Client struct {
	baseURL string
	http    *http.Client

	// Audit, if set, receives a record of every authorization decision.
	Audit audit.Recorder
}

func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		http:    &http.Client{Timeout: 2 * time.Second},
	}
}

// Allowed returns the policy decision. On any error it returns (false, err).
func (c *Client) Allowed(ctx context.Context, in Input) (bool, error) {
	body, err := json.Marshal(map[string]any{"input": in})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/v1/data/authmesh/authz/allow", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("opa unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("opa returned status %d", resp.StatusCode)
	}

	var out struct {
		Result *bool `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, fmt.Errorf("decode opa response: %w", err)
	}
	return out.Result != nil && *out.Result, nil
}
