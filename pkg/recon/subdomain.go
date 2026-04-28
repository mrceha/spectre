package recon

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default subdomain prefixes used when no wordlist is provided.
// Curated from the most commonly discovered subdomains across public bug bounty programs.
var defaultSubdomainPrefixes = []string{
	"www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
	"smtp", "secure", "vpn", "m", "shop", "ftp", "mail2", "test",
	"portal", "ns", "ww1", "host", "support", "dev", "web", "bbs",
	"ww42", "mx", "email", "cloud", "1", "2", "forum", "owa", "www2",
	"gw", "admin", "store", "mx1", "cdn", "api", "exchange", "app",
	"gov", "2tty", "vps", "govyty", "hgfgdf", "news", "1rer", "lkjkui",
	"demo", "staging", "stg", "uat", "sandbox", "qa", "pre", "prod",
	"internal", "intranet", "beta", "alpha", "legacy", "old", "new",
	"backup", "dr", "mirror", "proxy", "gateway", "edge", "lb",
	"db", "database", "sql", "mysql", "postgres", "mongo", "redis",
	"cache", "queue", "mq", "rabbit", "kafka", "elastic", "kibana",
	"grafana", "prometheus", "monitor", "nagios", "zabbix", "sentry",
	"jenkins", "ci", "cd", "build", "deploy", "release", "git",
	"gitlab", "bitbucket", "svn", "repo", "registry", "docker",
	"k8s", "kube", "kubernetes", "rancher", "swarm", "consul",
	"vault", "terraform", "ansible", "puppet", "chef", "salt",
	"auth", "sso", "login", "id", "identity", "oauth", "saml",
	"ldap", "ad", "directory", "accounts", "signup", "register",
	"status", "health", "ping", "uptime", "docs", "wiki", "help",
	"kb", "faq", "ticket", "jira", "confluence", "slack", "teams",
	"chat", "irc", "xmpp", "matrix", "meet", "zoom", "webinar",
	"crm", "erp", "hr", "payroll", "finance", "billing", "invoice",
	"payment", "pay", "checkout", "cart", "order", "shipping",
	"track", "analytics", "stats", "report", "dashboard", "panel",
	"cpanel", "plesk", "whm", "webmin", "phpmyadmin", "pma",
	"autodiscover", "autoconfig", "wpad", "proxy", "socks",
	"vpn2", "remote2", "citrix", "rdp", "ssh", "sftp", "ftps",
}

// SubdomainConfig holds enumeration configuration.
type SubdomainConfig struct {
	Timeout  time.Duration
	Workers  int
	Wordlist string // Path to a file with one prefix per line; empty uses defaults
}

// SubdomainEnumerator discovers subdomains via DNS resolution.
type SubdomainEnumerator struct {
	cfg SubdomainConfig
}

// NewSubdomainEnumerator creates an enumerator with the given configuration.
func NewSubdomainEnumerator(cfg SubdomainConfig) *SubdomainEnumerator {
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Workers == 0 {
		cfg.Workers = 50
	}
	return &SubdomainEnumerator{cfg: cfg}
}

// SubdomainResult represents a discovered subdomain.
type SubdomainResult struct {
	Subdomain string   `json:"subdomain"`
	IPs       []string `json:"ips"`
	CNAMEs    []string `json:"cnames,omitempty"`
}

// SubdomainResults aggregates enumeration output.
type SubdomainResults struct {
	Domain    string            `json:"domain"`
	Found     []SubdomainResult `json:"found"`
	Checked   int               `json:"checked"`
	Duration  string            `json:"duration"`
}

func (r *SubdomainResults) TableHeaders() []string {
	return []string{"SUBDOMAIN", "IP ADDRESSES", "CNAME"}
}

func (r *SubdomainResults) TableRows() [][]string {
	rows := make([][]string, len(r.Found))
	for i, s := range r.Found {
		rows[i] = []string{
			s.Subdomain,
			strings.Join(s.IPs, ", "),
			strings.Join(s.CNAMEs, ", "),
		}
	}
	return rows
}

func (r *SubdomainResults) Summary() string {
	return fmt.Sprintf("%d subdomain(s) found for %s (%d checked) — %s",
		len(r.Found), r.Domain, r.Checked, r.Duration)
}

// Enumerate discovers valid subdomains by resolving DNS for each prefix.
func (e *SubdomainEnumerator) Enumerate(ctx context.Context, domain string) (*SubdomainResults, error) {
	prefixes, err := e.loadPrefixes()
	if err != nil {
		return nil, err
	}

	start := time.Now()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: e.cfg.Timeout}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	var (
		results []SubdomainResult
		mu      sync.Mutex
		wg      sync.WaitGroup
	)

	workCh := make(chan string, len(prefixes))
	for i := 0; i < e.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for prefix := range workCh {
				if ctx.Err() != nil {
					return
				}

				fqdn := prefix + "." + domain

				lookupCtx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
				ips, err := resolver.LookupHost(lookupCtx, fqdn)
				cancel()

				if err != nil || len(ips) == 0 {
					continue
				}

				result := SubdomainResult{
					Subdomain: fqdn,
					IPs:       ips,
				}

				// Attempt CNAME lookup
				cnameCtx, cnameCancel := context.WithTimeout(ctx, e.cfg.Timeout)
				cname, err := resolver.LookupCNAME(cnameCtx, fqdn)
				cnameCancel()
				if err == nil && cname != "" && cname != fqdn+"." {
					result.CNAMEs = []string{strings.TrimSuffix(cname, ".")}
				}

				mu.Lock()
				results = append(results, result)
				mu.Unlock()
			}
		}()
	}

	for _, prefix := range prefixes {
		select {
		case workCh <- prefix:
		case <-ctx.Done():
			break
		}
	}
	close(workCh)
	wg.Wait()

	// Sort alphabetically
	sort.Slice(results, func(i, j int) bool {
		return results[i].Subdomain < results[j].Subdomain
	})

	return &SubdomainResults{
		Domain:   domain,
		Found:    results,
		Checked:  len(prefixes),
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}

// loadPrefixes reads the wordlist file or returns default prefixes.
func (e *SubdomainEnumerator) loadPrefixes() ([]string, error) {
	if e.cfg.Wordlist == "" {
		return defaultSubdomainPrefixes, nil
	}

	f, err := os.Open(e.cfg.Wordlist)
	if err != nil {
		return nil, fmt.Errorf("cannot open wordlist: %w", err)
	}
	defer f.Close()

	var prefixes []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			prefixes = append(prefixes, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading wordlist: %w", err)
	}

	if len(prefixes) == 0 {
		return nil, fmt.Errorf("wordlist is empty: %s", e.cfg.Wordlist)
	}

	return prefixes, nil
}
