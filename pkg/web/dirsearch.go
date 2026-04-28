// Package web implements HTTP-based reconnaissance modules including
// directory bruteforcing, security header analysis, and technology detection.
package web

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default directory/file paths for bruteforcing when no wordlist is supplied.
// Curated from common web application paths, admin panels, and config files.
var defaultPaths = []string{
	"admin", "login", "dashboard", "wp-admin", "wp-login.php",
	"administrator", "admin.php", "user", "users", "account",
	"api", "api/v1", "api/v2", "graphql", "swagger", "docs",
	"config", "configuration", "settings", "setup", "install",
	"backup", "backups", "db", "database", "dump", "export",
	"uploads", "upload", "files", "static", "assets", "media",
	"images", "img", "css", "js", "fonts", "public", "private",
	"console", "panel", "manage", "management", "portal",
	"phpmyadmin", "pma", "adminer", "phpinfo.php", "info.php",
	"test", "testing", "debug", "dev", "development", "staging",
	"robots.txt", "sitemap.xml", "crossdomain.xml", ".env",
	".git", ".git/config", ".git/HEAD", ".gitignore",
	".htaccess", ".htpasswd", "web.config", "wp-config.php",
	"server-status", "server-info", ".well-known", "health",
	"status", "ping", "version", "info", "metrics", "monitor",
	"cgi-bin", "cgi-bin/admin", "webdav", "xmlrpc.php",
	"wp-content", "wp-includes", "wp-json", "feed", "rss",
	"blog", "news", "forum", "shop", "store", "cart", "checkout",
	"payment", "invoice", "billing", "order", "orders",
	"search", "register", "signup", "signin", "auth", "oauth",
	"sso", "saml", "callback", "redirect", "logout", "reset",
	"forgot", "password", "profile", "preferences", "config.json",
	"config.yml", "config.yaml", "package.json", "composer.json",
	"Gemfile", "requirements.txt", "Makefile", "Dockerfile",
	"docker-compose.yml", ".dockerignore", "Vagrantfile",
	"tmp", "temp", "cache", "log", "logs", "error", "errors",
	"trace", "debug.log", "error.log", "access.log",
}

// DirSearchConfig holds directory search configuration.
type DirSearchConfig struct {
	Timeout  time.Duration
	Workers  int
	Wordlist string
}

// DirSearcher performs HTTP directory and file bruteforcing.
type DirSearcher struct {
	cfg    DirSearchConfig
	client *http.Client
}

// NewDirSearcher creates a searcher with the given configuration.
func NewDirSearcher(cfg DirSearchConfig) *DirSearcher {
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Workers == 0 {
		cfg.Workers = 30
	}
	return &DirSearcher{
		cfg: cfg,
		client: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				// Don't follow redirects — we want to detect them
				return http.ErrUseLastResponse
			},
		},
	}
}

// DirResult represents a discovered path.
type DirResult struct {
	Path       string `json:"path"`
	StatusCode int    `json:"status_code"`
	Size       int64  `json:"size"`
	Redirect   string `json:"redirect,omitempty"`
}

// DirSearchResults aggregates directory search output.
type DirSearchResults struct {
	BaseURL  string      `json:"base_url"`
	Found    []DirResult `json:"found"`
	Checked  int         `json:"checked"`
	Duration string      `json:"duration"`
}

func (r *DirSearchResults) TableHeaders() []string {
	return []string{"STATUS", "SIZE", "PATH", "REDIRECT"}
}

func (r *DirSearchResults) TableRows() [][]string {
	rows := make([][]string, len(r.Found))
	for i, d := range r.Found {
		size := fmt.Sprintf("%d B", d.Size)
		rows[i] = []string{
			fmt.Sprintf("%d", d.StatusCode),
			size,
			"/" + d.Path,
			d.Redirect,
		}
	}
	return rows
}

func (r *DirSearchResults) Summary() string {
	return fmt.Sprintf("%d path(s) found on %s (%d checked) — %s",
		len(r.Found), r.BaseURL, r.Checked, r.Duration)
}

// Search enumerates directories and files on the target URL.
func (ds *DirSearcher) Search(ctx context.Context, baseURL string) (*DirSearchResults, error) {
	baseURL = strings.TrimRight(baseURL, "/")

	// Ensure scheme is present
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}

	paths, err := ds.loadPaths()
	if err != nil {
		return nil, err
	}

	start := time.Now()
	var (
		results []DirResult
		mu      sync.Mutex
		wg      sync.WaitGroup
	)

	workCh := make(chan string, len(paths))
	for i := 0; i < ds.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range workCh {
				if ctx.Err() != nil {
					return
				}
				if r := ds.probe(ctx, baseURL, path); r != nil {
					mu.Lock()
					results = append(results, *r)
					mu.Unlock()
				}
			}
		}()
	}

	for _, p := range paths {
		select {
		case workCh <- p:
		case <-ctx.Done():
			break
		}
	}
	close(workCh)
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Path < results[j].Path
	})

	return &DirSearchResults{
		BaseURL:  baseURL,
		Found:    results,
		Checked:  len(paths),
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}

func (ds *DirSearcher) probe(ctx context.Context, baseURL, path string) *DirResult {
	url := baseURL + "/" + path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Spectre/1.0)")

	resp, err := ds.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// Filter out 404s and client errors that indicate non-existence
	if resp.StatusCode == 404 || resp.StatusCode == 400 || resp.StatusCode == 502 || resp.StatusCode == 503 {
		return nil
	}

	result := &DirResult{
		Path:       path,
		StatusCode: resp.StatusCode,
		Size:       resp.ContentLength,
	}

	// Capture redirect target
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			result.Redirect = loc
		}
	}

	return result
}

func (ds *DirSearcher) loadPaths() ([]string, error) {
	if ds.cfg.Wordlist == "" {
		return defaultPaths, nil
	}

	f, err := os.Open(ds.cfg.Wordlist)
	if err != nil {
		return nil, fmt.Errorf("cannot open wordlist: %w", err)
	}
	defer f.Close()

	var paths []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			paths = append(paths, strings.TrimLeft(line, "/"))
		}
	}
	return paths, scanner.Err()
}
