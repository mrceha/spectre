// Package recon implements network reconnaissance primitives including
// port scanning, subdomain enumeration, and WHOIS lookups.
package recon

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Well-known service names by port number.
var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios", 143: "imap", 161: "snmp", 389: "ldap",
	443: "https", 445: "smb", 465: "smtps", 587: "submission",
	636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql",
	1521: "oracle", 1723: "pptp", 3306: "mysql", 3389: "rdp",
	5432: "postgres", 5900: "vnc", 6379: "redis", 8080: "http-alt",
	8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

// PortScanConfig holds scanner configuration.
type PortScanConfig struct {
	Timeout time.Duration
	Workers int
}

// PortScanner performs concurrent TCP connect scans.
type PortScanner struct {
	cfg PortScanConfig
}

// NewPortScanner creates a scanner with the given configuration.
func NewPortScanner(cfg PortScanConfig) *PortScanner {
	if cfg.Timeout == 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Workers == 0 {
		cfg.Workers = 100
	}
	return &PortScanner{cfg: cfg}
}

// PortResult represents the state of a single scanned port.
type PortResult struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

// ScanResults aggregates port scan output.
type ScanResults struct {
	Target   string       `json:"target"`
	IP       string       `json:"ip"`
	Ports    []PortResult `json:"ports"`
	Duration string       `json:"duration"`
}

func (r *ScanResults) TableHeaders() []string {
	return []string{"PORT", "STATE", "SERVICE", "BANNER"}
}

func (r *ScanResults) TableRows() [][]string {
	rows := make([][]string, len(r.Ports))
	for i, p := range r.Ports {
		rows[i] = []string{
			fmt.Sprintf("%d/tcp", p.Port),
			p.State,
			p.Service,
			p.Banner,
		}
	}
	return rows
}

func (r *ScanResults) Summary() string {
	return fmt.Sprintf("%d open port(s) on %s (%s) — scanned in %s", len(r.Ports), r.Target, r.IP, r.Duration)
}

// Scan performs a TCP connect scan on the specified ports.
// The portSpec supports individual ports, ranges, and comma-separated combinations.
func (s *PortScanner) Scan(ctx context.Context, target, portSpec string) (*ScanResults, error) {
	ports, err := parsePorts(portSpec)
	if err != nil {
		return nil, fmt.Errorf("invalid port spec: %w", err)
	}

	// Resolve target to IP
	ips, err := net.LookupHost(target)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve %s: %w", target, err)
	}
	ip := ips[0]

	start := time.Now()
	results := make([]PortResult, 0)
	var mu sync.Mutex

	// Fan-out work to a bounded pool of goroutines
	portCh := make(chan int, len(ports))
	var wg sync.WaitGroup

	for i := 0; i < s.cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portCh {
				if ctx.Err() != nil {
					return
				}
				if r := s.probePort(ip, port); r != nil {
					mu.Lock()
					results = append(results, *r)
					mu.Unlock()
				}
			}
		}()
	}

	for _, p := range ports {
		select {
		case portCh <- p:
		case <-ctx.Done():
			break
		}
	}
	close(portCh)
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].Port < results[j].Port })

	return &ScanResults{
		Target:   target,
		IP:       ip,
		Ports:    results,
		Duration: time.Since(start).Round(time.Millisecond).String(),
	}, nil
}

func (s *PortScanner) probePort(ip string, port int) *PortResult {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, s.cfg.Timeout)
	if err != nil {
		return nil
	}

	service := serviceNames[port]
	if service == "" {
		service = "unknown"
	}

	// Attempt banner grab with a short deadline
	banner := ""
	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	if n > 0 {
		banner = strings.TrimSpace(string(buf[:n]))
		// Truncate noisy banners
		if len(banner) > 80 {
			banner = banner[:80] + "..."
		}
	}
	conn.Close()

	return &PortResult{
		Port:    port,
		State:   "open",
		Service: service,
		Banner:  banner,
	}
}

// parsePorts converts a port specification string into a sorted slice of port numbers.
func parsePorts(spec string) ([]int, error) {
	seen := make(map[int]struct{})

	for _, seg := range strings.Split(spec, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}

		if strings.Contains(seg, "-") {
			parts := strings.SplitN(seg, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("invalid range: %s", seg)
			}
			if start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("port range out of bounds: %s", seg)
			}
			for p := start; p <= end; p++ {
				seen[p] = struct{}{}
			}
		} else {
			p, err := strconv.Atoi(seg)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("invalid port: %s", seg)
			}
			seen[p] = struct{}{}
		}
	}

	ports := make([]int, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	return ports, nil
}
