package pipeline

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxDeobfuscationDepth  = 5
	maxDeobfuscatedBytes   = 256 << 10 // 256 KiB safety limit
	minBase64CandidateSize = 16
)

// DeobfuscationResult captures the result of multi-layer script deobfuscation.
type DeobfuscationResult struct {
	Original      string   `json:"original"`
	Deobfuscated  string   `json:"deobfuscated"`
	LayersDecoded int      `json:"layers_decoded"`
	Techniques    []string `json:"techniques,omitempty"`
}

var (
	// Matches common base64 decoding idioms in bash, python, php, and powershell.
	base64IdiomPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)echo\s+['"]?([A-Za-z0-9+/=]{16,})['"]?\s*\|\s*base64\s+-d`),
		regexp.MustCompile(`(?i)base64\.b64decode\(\s*b?['"]([A-Za-z0-9+/=]{16,})['"]\s*\)`),
		regexp.MustCompile(`(?i)base64_decode\(\s*['"]([A-Za-z0-9+/=]{16,})['"]\s*\)`),
		regexp.MustCompile(`(?i)(?:FromBase64String\(\s*['"]|-e(?:ncodedcommand)?\s+['"]?)([A-Za-z0-9+/=]{16,})['"]?`),
	}
	hexEscapeRe = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){4,}`)
	hexIdiomRe  = regexp.MustCompile(`(?i)(?:echo\s+['"]?([0-9a-fA-F]{16,})['"]?\s*\|\s*xxd\s+-r\s+-p|bytes\.fromhex\(\s*['"]([0-9a-fA-F]{16,})['"]\s*\))`)
	evalWrapRe  = regexp.MustCompile(`(?is)\b(?:eval|exec)\s*\(\s*['"]([^'"]{8,})['"]\s*\)`)
)

// DeobfuscateScript performs bounded multi-layer base64, hex, and eval/exec unwrapping.
func DeobfuscateScript(script string) DeobfuscationResult {
	res := DeobfuscationResult{
		Original:     script,
		Deobfuscated: script,
	}
	if strings.TrimSpace(script) == "" {
		return res
	}

	techSeen := make(map[string]struct{})
	addTech := func(t string) {
		if _, ok := techSeen[t]; !ok {
			techSeen[t] = struct{}{}
			res.Techniques = append(res.Techniques, t)
		}
	}

	current := script
	for layer := 0; layer < maxDeobfuscationDepth; layer++ {
		if len(current) > maxDeobfuscatedBytes {
			break
		}
		changed := false

		// 1. Decode base64 idioms.
		for _, re := range base64IdiomPatterns {
			matches := re.FindAllStringSubmatch(current, -1)
			for _, m := range matches {
				if len(m) < 2 {
					continue
				}
				decoded, ok := tryDecodeBase64Text(m[1])
				if ok {
					current = strings.ReplaceAll(current, m[0], decoded)
					addTech("base64")
					changed = true
				}
			}
		}

		// 2. Decode hex idioms (xxd -r -p / bytes.fromhex).
		for _, m := range hexIdiomRe.FindAllStringSubmatch(current, -1) {
			hexStr := m[1]
			if hexStr == "" && len(m) > 2 {
				hexStr = m[2]
			}
			if decoded, ok := tryDecodeHexText(hexStr); ok {
				current = strings.ReplaceAll(current, m[0], decoded)
				addTech("hex")
				changed = true
			}
		}

		// 3. Decode \xNN escape sequences.
		if hexEscapeRe.MatchString(current) {
			replaced := hexEscapeRe.ReplaceAllStringFunc(current, func(seq string) string {
				clean := strings.ReplaceAll(seq, `\x`, "")
				if decoded, ok := tryDecodeHexText(clean); ok {
					addTech("hex_escape")
					changed = true
					return decoded
				}
				return seq
			})
			current = replaced
		}

		// 4. Unwrap literal eval("...") / exec("...") wrappers.
		if evalWrapRe.MatchString(current) {
			replaced := evalWrapRe.ReplaceAllStringFunc(current, func(full string) string {
				sub := evalWrapRe.FindStringSubmatch(full)
				if len(sub) >= 2 && sub[1] != "" {
					addTech("eval_unwrap")
					changed = true
					return sub[1]
				}
				return full
			})
			current = replaced
		}

		if !changed {
			break
		}
		res.LayersDecoded++
	}

	res.Deobfuscated = current
	return res
}

func tryDecodeBase64Text(encoded string) (string, bool) {
	if len(encoded) < minBase64CandidateSize {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "="))
		if err != nil {
			return "", false
		}
	}
	if len(raw) == 0 || len(raw) > maxDeobfuscatedBytes {
		return "", false
	}
	// Handle PowerShell UTF-16LE base64 payloads.
	if decoded, ok := tryDecodeUTF16LE(raw); ok {
		return decoded, true
	}
	if !isMostlyPrintableUTF8(raw) {
		return "", false
	}
	return string(raw), true
}

func tryDecodeUTF16LE(raw []byte) (string, bool) {
	if len(raw) < 4 || len(raw)%2 != 0 {
		return "", false
	}
	zeroHi := 0
	var out bytes.Buffer
	for i := 0; i < len(raw); i += 2 {
		if raw[i+1] == 0 {
			zeroHi++
		}
		if raw[i+1] != 0 || (raw[i] < 0x09 && raw[i] != '\n' && raw[i] != '\r') {
			return "", false
		}
		out.WriteByte(raw[i])
	}
	if zeroHi == len(raw)/2 && isMostlyPrintableUTF8(out.Bytes()) {
		return out.String(), true
	}
	return "", false
}

func tryDecodeHexText(hexStr string) (string, bool) {
	if len(hexStr) < 8 || len(hexStr)%2 != 0 {
		return "", false
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil || len(raw) == 0 || len(raw) > maxDeobfuscatedBytes {
		return "", false
	}
	if !isMostlyPrintableUTF8(raw) {
		return "", false
	}
	return string(raw), true
}

func isMostlyPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if (r >= 0x20 && r <= 0x7e) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && printable*100/total >= 85
}
