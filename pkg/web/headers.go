package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type HeaderConfig struct {
	Timeout time.Duration
}

type HeaderAnalyzer struct {
	cfg    HeaderConfig
	client *http.Client
}

func NewHeaderAnalyzer(cfg HeaderConfig) *HeaderAnalyzer {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &HeaderAnalyzer{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

type HeaderCheck struct {
	Header   string `json:"header"`
	Value    string `json:"value"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Note     string `json:"note"`
}

type HeaderResults struct {
	URL      string        `json:"url"`
	Server   string        `json:"server,omitempty"`
	Headers  []HeaderCheck `json:"headers"`
	Score    int           `json:"score"`
	Grade    string        `json:"grade"`
	Duration string        `json:"duration"`
}

func (r *HeaderResults) TableHeaders() []string {
	return []string{"HEADER", "STATUS", "SEVERITY", "NOTE"}
}

func (r *HeaderResults) TableRows() [][]string {
	rows := make([][]string, len(r.Headers))
	for i, h := range r.Headers {
		rows[i] = []string{h.Header, h.Status, h.Severity, h.Note}
	}
	return rows
}

func (r *HeaderResults) Summary() string {
	return fmt.Sprintf("Security score: %d/100 (Grade: %s) — %s for %s", r.Score, r.Grade, r.Duration, r.URL)
}

type headerDef struct {
	name     string
	required bool
	weight   int
}

var headerDefs = []headerDef{
	{"Strict-Transport-Security", true, 15},
	{"Content-Security-Policy", true, 15},
	{"X-Frame-Options", true, 10},
	{"X-Content-Type-Options", true, 10},
	{"X-XSS-Protection", false, 5},
	{"Referrer-Policy", true, 10},
	{"Permissions-Policy", false, 10},
	{"X-Powered-By", false, 5},
	{"Server", false, 5},
	{"Cache-Control", false, 5},
}

func evaluateHeader(name, value string) (status, severity, note string) {
	switch name {
	case "Strict-Transport-Security":
		if value == "" {
			return "missing", "high", "HSTS not set — vulnerable to downgrade attacks"
		}
		if strings.Contains(value, "preload") {
			return "present", "info", "HSTS fully configured with preload"
		}
		return "present", "info", "HSTS enabled"
	case "Content-Security-Policy":
		if value == "" {
			return "missing", "high", "No CSP — vulnerable to XSS"
		}
		if strings.Contains(value, "unsafe-inline") {
			return "weak", "medium", "CSP contains unsafe directives"
		}
		return "present", "info", "CSP configured"
	case "X-Frame-Options":
		if value == "" {
			return "missing", "medium", "Missing — vulnerable to clickjacking"
		}
		return "present", "info", "Clickjacking protection enabled"
	case "X-Content-Type-Options":
		if value == "" {
			return "missing", "medium", "Missing — browser may MIME-sniff"
		}
		return "present", "info", "MIME sniffing disabled"
	case "Referrer-Policy":
		if value == "" {
			return "missing", "medium", "No referrer policy — may leak URLs"
		}
		return "present", "info", "Referrer policy set"
	case "Permissions-Policy":
		if value == "" {
			return "missing", "medium", "No permissions policy"
		}
		return "present", "info", "Feature restrictions set"
	case "X-Powered-By":
		if value == "" {
			return "present", "info", "Not disclosed (good)"
		}
		return "weak", "low", "Technology disclosed: " + value
	case "Server":
		if value == "" {
			return "present", "info", "Not disclosed"
		}
		if strings.Contains(value, "/") {
			return "weak", "low", "Version exposed: " + value
		}
		return "present", "info", "Server: " + value
	default:
		if value == "" {
			return "missing", "low", "Not set"
		}
		return "present", "info", value
	}
}

// Analyze fetches HTTP headers and evaluates security posture.
func (a *HeaderAnalyzer) Analyze(ctx context.Context, targetURL string) (*HeaderResults, error) {
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "https://" + targetURL
	}
	start := time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Spectre/1.0)")

	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	score := 100
	checks := make([]HeaderCheck, 0, len(headerDefs))

	for _, hd := range headerDefs {
		value := resp.Header.Get(hd.name)
		status, severity, note := evaluateHeader(hd.name, value)

		checks = append(checks, HeaderCheck{
			Header: hd.name, Value: value,
			Status: status, Severity: severity, Note: note,
		})

		if status == "missing" && hd.required {
			score -= hd.weight
		} else if status == "weak" {
			score -= hd.weight / 2
		}
	}
	if score < 0 {
		score = 0
	}

	grade := "F"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 80:
		grade = "B"
	case score >= 65:
		grade = "C"
	case score >= 50:
		grade = "D"
	}

	return &HeaderResults{
		URL: targetURL, Server: resp.Header.Get("Server"),
		Headers: checks, Score: score, Grade: grade,
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}
