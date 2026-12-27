package pipeline

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// IOCSet holds structured indicators of compromise extracted from timelines and payloads.
type IOCSet struct {
	IPs         []string `json:"ips,omitempty"`
	Domains     []string `json:"domains,omitempty"`
	URLs        []string `json:"urls,omitempty"`
	Wallets     []string `json:"wallets,omitempty"`
	Persistence []string `json:"persistence,omitempty"`
	Hashes      []string `json:"hashes,omitempty"`
}

func (s *IOCSet) UnmarshalJSON(data []byte) error {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte{'['}) {
		type structuredIOCs IOCSet
		return json.Unmarshal(data, (*structuredIOCs)(s))
	}

	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return err
	}
	var typed IOCSet
	sets := make([]IOCSet, 0, len(entries)+1)
	for _, entry := range entries {
		if bytes.HasPrefix(entry, []byte{'"'}) {
			var value string
			if json.Unmarshal(entry, &value) == nil {
				if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && isInterestingIP(addr) {
					typed.IPs = append(typed.IPs, addr.String())
				} else {
					sets = append(sets, ExtractIOCs(value))
				}
			}
			continue
		}
		var indicator struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		}
		if json.Unmarshal(entry, &indicator) != nil {
			continue
		}
		value := strings.TrimSpace(indicator.Value)
		if value == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(indicator.Type)) {
		case "ip":
			typed.IPs = append(typed.IPs, value)
		case "domain":
			typed.Domains = append(typed.Domains, value)
		case "url":
			typed.URLs = append(typed.URLs, value)
		case "wallet":
			typed.Wallets = append(typed.Wallets, value)
		case "persistence":
			typed.Persistence = append(typed.Persistence, value)
		case "hash":
			typed.Hashes = append(typed.Hashes, value)
		}
	}
	*s = MergeIOCs(append(sets, typed)...)
	return nil
}

var (
	ipv4Re    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	urlRe     = regexp.MustCompile(`https?://[^\s"'<>|;\\]+`)
	ethRe     = regexp.MustCompile(`\b0x[a-fA-F0-9]{40}\b`)
	btcRe     = regexp.MustCompile(`\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b`)
	xmrRe     = regexp.MustCompile(`\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b`)
	sha256Re  = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`)
	domainRe  = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|tk|pw|cc|info|biz|onion|invalid)\b`)
	persistRe = []struct {
		label string
		re    *regexp.Regexp
	}{
		{"crontab", regexp.MustCompile(`(?i)(crontab|/etc/cron\.|/var/spool/cron)`)},
		{"systemd_service", regexp.MustCompile(`(?i)(systemctl\s+enable|/etc/systemd/system)`)},
		{"ssh_authorized_keys", regexp.MustCompile(`(?i)authorized_keys`)},
		{"rc_local", regexp.MustCompile(`(?i)/etc/rc\.local`)},
		{"shell_profile", regexp.MustCompile(`(?i)(\.bashrc|\.profile|/etc/profile)`)},
	}
)

// ExtractIOCs scans arbitrary text (commands, scripts, strings, decompiled code) for structured IOCs.
func ExtractIOCs(text string) IOCSet {
	ips := make(map[string]struct{})
	domains := make(map[string]struct{})
	urls := make(map[string]struct{})
	wallets := make(map[string]struct{})
	persistence := make(map[string]struct{})
	hashes := make(map[string]struct{})

	for _, match := range urlRe.FindAllString(text, -1) {
		cleaned := strings.TrimRight(match, ".,);'\"")
		if cleaned == "" {
			continue
		}
		urls[cleaned] = struct{}{}
		if parsed, err := url.Parse(cleaned); err == nil && parsed.Hostname() != "" {
			host := strings.ToLower(parsed.Hostname())
			if addr, err := netip.ParseAddr(host); err == nil {
				if isInterestingIP(addr) {
					ips[addr.String()] = struct{}{}
				}
			} else if strings.Contains(host, ".") {
				domains[host] = struct{}{}
			}
		}
	}

	for _, match := range ipv4Re.FindAllString(text, -1) {
		if addr, err := netip.ParseAddr(match); err == nil && isInterestingIP(addr) {
			ips[addr.String()] = struct{}{}
		}
	}

	for _, match := range domainRe.FindAllString(text, -1) {
		domains[strings.ToLower(match)] = struct{}{}
	}

	for _, match := range ethRe.FindAllString(text, -1) {
		wallets[match] = struct{}{}
	}
	for _, match := range btcRe.FindAllString(text, -1) {
		wallets[match] = struct{}{}
	}
	for _, match := range xmrRe.FindAllString(text, -1) {
		wallets[match] = struct{}{}
	}

	for _, match := range sha256Re.FindAllString(text, -1) {
		hashes[strings.ToLower(match)] = struct{}{}
	}

	for _, p := range persistRe {
		if p.re.MatchString(text) {
			persistence[p.label] = struct{}{}
		}
	}

	return IOCSet{
		IPs:         sortedKeys(ips),
		Domains:     sortedKeys(domains),
		URLs:        sortedKeys(urls),
		Wallets:     sortedKeys(wallets),
		Persistence: sortedKeys(persistence),
		Hashes:      sortedKeys(hashes),
	}
}

// MergeIOCs combines multiple IOCSet values into one deduplicated, sorted IOCSet.
func MergeIOCs(sets ...IOCSet) IOCSet {
	ips := make(map[string]struct{})
	domains := make(map[string]struct{})
	urls := make(map[string]struct{})
	wallets := make(map[string]struct{})
	persistence := make(map[string]struct{})
	hashes := make(map[string]struct{})

	for _, s := range sets {
		for _, v := range s.IPs {
			ips[v] = struct{}{}
		}
		for _, v := range s.Domains {
			domains[v] = struct{}{}
		}
		for _, v := range s.URLs {
			urls[v] = struct{}{}
		}
		for _, v := range s.Wallets {
			wallets[v] = struct{}{}
		}
		for _, v := range s.Persistence {
			persistence[v] = struct{}{}
		}
		for _, v := range s.Hashes {
			hashes[v] = struct{}{}
		}
	}

	return IOCSet{
		IPs:         sortedKeys(ips),
		Domains:     sortedKeys(domains),
		URLs:        sortedKeys(urls),
		Wallets:     sortedKeys(wallets),
		Persistence: sortedKeys(persistence),
		Hashes:      sortedKeys(hashes),
	}
}

func isInterestingIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	return true
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
