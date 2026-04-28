package recon

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// WhoisConfig holds WHOIS client configuration.
type WhoisConfig struct {
	Timeout time.Duration
}

// WhoisClient performs WHOIS lookups against registrar databases.
type WhoisClient struct {
	cfg WhoisConfig
}

// NewWhoisClient creates a client with the given configuration.
func NewWhoisClient(cfg WhoisConfig) *WhoisClient {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &WhoisClient{cfg: cfg}
}

// WhoisField represents a single key-value pair from the WHOIS response.
type WhoisField struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// WhoisResults contains parsed WHOIS information.
type WhoisResults struct {
	Domain   string       `json:"domain"`
	Server   string       `json:"server"`
	Fields   []WhoisField `json:"fields"`
	RawText  string       `json:"raw_text,omitempty"`
	Duration string       `json:"duration"`
}

func (r *WhoisResults) TableHeaders() []string {
	return []string{"FIELD", "VALUE"}
}

func (r *WhoisResults) TableRows() [][]string {
	rows := make([][]string, len(r.Fields))
	for i, f := range r.Fields {
		value := f.Value
		if len(value) > 60 {
			value = value[:60] + "..."
		}
		rows[i] = []string{f.Key, value}
	}
	return rows
}

func (r *WhoisResults) Summary() string {
	return fmt.Sprintf("WHOIS data for %s via %s — %s", r.Domain, r.Server, r.Duration)
}

// TLD-to-WHOIS-server mapping for common extensions.
var whoisServers = map[string]string{
	"com":  "whois.verisign-grs.com",
	"net":  "whois.verisign-grs.com",
	"org":  "whois.pir.org",
	"info": "whois.afilias.net",
	"io":   "whois.nic.io",
	"co":   "whois.nic.co",
	"me":   "whois.nic.me",
	"dev":  "whois.nic.google",
	"app":  "whois.nic.google",
	"xyz":  "whois.nic.xyz",
	"edu":  "whois.educause.edu",
	"gov":  "whois.dotgov.gov",
	"uk":   "whois.nic.uk",
	"de":   "whois.denic.de",
	"fr":   "whois.nic.fr",
	"nl":   "whois.sidn.nl",
	"ru":   "whois.tcinet.ru",
	"br":   "whois.registro.br",
	"au":   "whois.auda.org.au",
	"ca":   "whois.cira.ca",
	"eu":   "whois.eu",
	"ba":   "whois.nic.ba",
}

// Lookup performs a WHOIS query for the given domain.
func (c *WhoisClient) Lookup(ctx context.Context, domain string) (*WhoisResults, error) {
	start := time.Now()
	domain = strings.TrimSpace(strings.ToLower(domain))

	// Determine the appropriate WHOIS server
	server := c.resolveServer(domain)
	if server == "" {
		return nil, fmt.Errorf("no WHOIS server known for domain: %s", domain)
	}

	// Query the WHOIS server
	raw, err := c.query(ctx, server, domain)
	if err != nil {
		return nil, fmt.Errorf("whois query failed: %w", err)
	}

	// Some registrars return a referral to another WHOIS server
	if referral := extractReferral(raw); referral != "" && referral != server {
		if referred, err := c.query(ctx, referral, domain); err == nil {
			raw = referred
			server = referral
		}
	}

	fields := parseWhoisResponse(raw)

	return &WhoisResults{
		Domain:   domain,
		Server:   server,
		Fields:   fields,
		RawText:  raw,
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}

func (c *WhoisClient) resolveServer(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return ""
	}
	tld := parts[len(parts)-1]
	if server, ok := whoisServers[tld]; ok {
		return server
	}
	// Fallback: try whois.nic.<tld>
	return "whois.nic." + tld
}

func (c *WhoisClient) query(ctx context.Context, server, domain string) (string, error) {
	addr := net.JoinHostPort(server, "43")

	dialer := net.Dialer{Timeout: c.cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", fmt.Errorf("connect to %s: %w", server, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(c.cfg.Timeout))

	// Send query
	_, err = fmt.Fprintf(conn, "%s\r\n", domain)
	if err != nil {
		return "", fmt.Errorf("write query: %w", err)
	}

	// Read response
	var sb strings.Builder
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		sb.WriteString(scanner.Text())
		sb.WriteString("\n")
	}

	return sb.String(), nil
}

// extractReferral looks for a referral WHOIS server in the response.
func extractReferral(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "refer:") || strings.HasPrefix(lower, "whois server:") || strings.HasPrefix(lower, "registrar whois server:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				server := strings.TrimSpace(parts[1])
				if server != "" {
					return server
				}
			}
		}
	}
	return ""
}

// parseWhoisResponse extracts key-value fields from raw WHOIS text.
func parseWhoisResponse(raw string) []WhoisField {
	var fields []WhoisField
	seen := make(map[string]bool)

	// Fields we care about, in display order
	priority := []string{
		"domain name", "registrar", "registrar url",
		"creation date", "updated date", "registry expiry date",
		"registrant organization", "registrant country",
		"name server", "dnssec", "status",
	}
	prioritySet := make(map[string]bool)
	for _, p := range priority {
		prioritySet[p] = true
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ">>>") {
			continue
		}

		idx := strings.Index(line, ":")
		if idx < 1 {
			continue
		}

		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		keyLower := strings.ToLower(key)

		if !prioritySet[keyLower] {
			continue
		}

		// Allow duplicate "Name Server" entries
		dedup := keyLower + "=" + value
		if seen[dedup] && keyLower != "name server" && keyLower != "status" {
			continue
		}
		seen[dedup] = true

		fields = append(fields, WhoisField{Key: key, Value: value})
	}

	return fields
}
