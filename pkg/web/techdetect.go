package web

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// TechConfig holds technology detector configuration.
type TechConfig struct {
	Timeout time.Duration
}

// TechDetector identifies technologies used by a web application.
type TechDetector struct {
	cfg    TechConfig
	client *http.Client
}

// NewTechDetector creates a detector with the given configuration.
func NewTechDetector(cfg TechConfig) *TechDetector {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &TechDetector{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

// TechMatch represents a detected technology.
type TechMatch struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"` // "high", "medium", "low"
	Evidence   string `json:"evidence"`
}

// TechResults aggregates detection output.
type TechResults struct {
	URL      string      `json:"url"`
	Techs    []TechMatch `json:"technologies"`
	Duration string      `json:"duration"`
}

func (r *TechResults) TableHeaders() []string {
	return []string{"TECHNOLOGY", "CATEGORY", "CONFIDENCE", "EVIDENCE"}
}

func (r *TechResults) TableRows() [][]string {
	rows := make([][]string, len(r.Techs))
	for i, t := range r.Techs {
		evidence := t.Evidence
		if len(evidence) > 50 {
			evidence = evidence[:50] + "..."
		}
		rows[i] = []string{t.Name, t.Category, t.Confidence, evidence}
	}
	return rows
}

func (r *TechResults) Summary() string {
	return fmt.Sprintf("%d technology(ies) detected on %s — %s", len(r.Techs), r.URL, r.Duration)
}

// signature defines a pattern to match in headers or body.
type signature struct {
	name       string
	category   string
	headerKey  string
	headerRe   *regexp.Regexp
	bodyRe     *regexp.Regexp
	confidence string
}

var signatures = []signature{
	// Web servers
	{name: "Nginx", category: "Web Server", headerKey: "Server", headerRe: regexp.MustCompile(`(?i)nginx`), confidence: "high"},
	{name: "Apache", category: "Web Server", headerKey: "Server", headerRe: regexp.MustCompile(`(?i)apache`), confidence: "high"},
	{name: "Cloudflare", category: "CDN", headerKey: "Server", headerRe: regexp.MustCompile(`(?i)cloudflare`), confidence: "high"},
	{name: "LiteSpeed", category: "Web Server", headerKey: "Server", headerRe: regexp.MustCompile(`(?i)litespeed`), confidence: "high"},
	{name: "IIS", category: "Web Server", headerKey: "Server", headerRe: regexp.MustCompile(`(?i)microsoft-iis`), confidence: "high"},

	// Frameworks (body-based)
	{name: "WordPress", category: "CMS", bodyRe: regexp.MustCompile(`(?i)wp-content|wp-includes|wordpress`), confidence: "high"},
	{name: "React", category: "JS Framework", bodyRe: regexp.MustCompile(`(?i)react\.production\.min|_react|__NEXT_DATA__`), confidence: "medium"},
	{name: "Next.js", category: "JS Framework", bodyRe: regexp.MustCompile(`(?i)__NEXT_DATA__|_next/static`), confidence: "high"},
	{name: "Vue.js", category: "JS Framework", bodyRe: regexp.MustCompile(`(?i)vue\.min\.js|v-cloak|vue-router`), confidence: "medium"},
	{name: "Angular", category: "JS Framework", bodyRe: regexp.MustCompile(`(?i)ng-version|angular\.min\.js|ng-app`), confidence: "medium"},
	{name: "jQuery", category: "JS Library", bodyRe: regexp.MustCompile(`(?i)jquery[\.-][\d]|jquery\.min\.js`), confidence: "high"},
	{name: "Bootstrap", category: "CSS Framework", bodyRe: regexp.MustCompile(`(?i)bootstrap\.min\.(css|js)|bootstrap-`), confidence: "high"},
	{name: "Tailwind CSS", category: "CSS Framework", bodyRe: regexp.MustCompile(`(?i)tailwindcss|tailwind\.min\.css`), confidence: "medium"},
	{name: "Laravel", category: "PHP Framework", bodyRe: regexp.MustCompile(`(?i)laravel|csrf-token.*content`), confidence: "medium"},
	{name: "Django", category: "Python Framework", bodyRe: regexp.MustCompile(`(?i)csrfmiddlewaretoken|django`), confidence: "medium"},
	{name: "Ruby on Rails", category: "Ruby Framework", bodyRe: regexp.MustCompile(`(?i)csrf-param|rails|turbolinks`), confidence: "medium"},
	{name: "Shopify", category: "E-Commerce", bodyRe: regexp.MustCompile(`(?i)cdn\.shopify\.com|shopify`), confidence: "high"},
	{name: "Drupal", category: "CMS", bodyRe: regexp.MustCompile(`(?i)drupal\.js|sites/default/files`), confidence: "high"},
	{name: "Joomla", category: "CMS", bodyRe: regexp.MustCompile(`(?i)/media/jui/|joomla`), confidence: "high"},

	// Header-based
	{name: "PHP", category: "Language", headerKey: "X-Powered-By", headerRe: regexp.MustCompile(`(?i)php`), confidence: "high"},
	{name: "ASP.NET", category: "Framework", headerKey: "X-Powered-By", headerRe: regexp.MustCompile(`(?i)asp\.net`), confidence: "high"},
	{name: "Express.js", category: "Framework", headerKey: "X-Powered-By", headerRe: regexp.MustCompile(`(?i)express`), confidence: "high"},
	{name: "Varnish", category: "Cache", headerKey: "Via", headerRe: regexp.MustCompile(`(?i)varnish`), confidence: "high"},
	{name: "Cloudflare", category: "CDN", headerKey: "CF-RAY", headerRe: regexp.MustCompile(`.+`), confidence: "high"},
	{name: "AWS", category: "Hosting", headerKey: "X-Amz-Cf-Id", headerRe: regexp.MustCompile(`.+`), confidence: "high"},
}

// Detect identifies technologies used on the target URL.
func (d *TechDetector) Detect(ctx context.Context, targetURL string) (*TechResults, error) {
	if !strings.HasPrefix(targetURL, "http") {
		targetURL = "https://" + targetURL
	}
	start := time.Now()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Spectre/1.0)")

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	// Read body (capped at 512KB to avoid memory issues on huge pages)
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	body := string(bodyBytes)

	seen := make(map[string]bool)
	var matches []TechMatch

	for _, sig := range signatures {
		if seen[sig.name] {
			continue
		}

		// Header-based detection
		if sig.headerKey != "" && sig.headerRe != nil {
			hval := resp.Header.Get(sig.headerKey)
			if hval != "" && sig.headerRe.MatchString(hval) {
				seen[sig.name] = true
				matches = append(matches, TechMatch{
					Name: sig.name, Category: sig.category,
					Confidence: sig.confidence, Evidence: sig.headerKey + ": " + hval,
				})
				continue
			}
		}

		// Body-based detection
		if sig.bodyRe != nil {
			if loc := sig.bodyRe.FindString(body); loc != "" {
				seen[sig.name] = true
				matches = append(matches, TechMatch{
					Name: sig.name, Category: sig.category,
					Confidence: sig.confidence, Evidence: "body: " + loc,
				})
			}
		}
	}

	return &TechResults{
		URL: targetURL, Techs: matches,
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}
