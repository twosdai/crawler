package browser

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/twosdai/crawler/internal/storage"
)

type functionHighlights struct {
	entry             string
	External, Notable []string
	deep              string
}

type functionRow struct {
	storage.Function
	Highlights functionHighlights
}

type badge struct{ Kind, Label, Detail string }

func (h functionHighlights) Badges() []badge {
	var out []badge
	if h.entry != "" {
		out = append(out, badge{"entry", "Entry point", h.entry})
	}
	if len(h.External) != 0 {
		out = append(out, badge{"external", "External calls", strings.Join(h.External, ", ")})
	}
	if len(h.Notable) != 0 {
		out = append(out, badge{"strings", "Notable strings", strings.Join(h.Notable, "\n")})
	}
	if h.deep != "" {
		out = append(out, badge{"deep", "Deeper work", h.deep})
	}
	return out
}

func (h functionHighlights) count() int {
	n := 0
	for _, set := range [...]bool{h.entry != "", len(h.External) > 0, len(h.Notable) > 0, h.deep != ""} {
		if set {
			n++
		}
	}
	return n
}

func (h functionHighlights) matches(filter string) bool {
	switch filter {
	case "highlighted":
		return h.count() > 0
	case "entry":
		return h.entry != ""
	case "external":
		return len(h.External) > 0
	case "strings":
		return len(h.Notable) > 0
	case "deep":
		return h.deep != ""
	default:
		return true
	}
}

func functionIndex(functions []storage.Function) map[string]int {
	index := make(map[string]int, len(functions))
	for _, f := range functions {
		index[f.Name] = 0
	}
	for _, f := range functions {
		for _, name := range f.Callees {
			if n, ok := index[name]; ok {
				index[name] = n + 1
			}
		}
	}
	return index
}

var goInitSuffix = regexp.MustCompile(`\.init(?:\.[0-9]+)?$`)

func standardGoPackage(pkg string) bool {
	first, _, _ := strings.Cut(pkg, "/")
	switch first {
	case "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto", "database", "debug",
		"embed", "encoding", "errors", "expvar", "flag", "fmt", "go", "hash", "html", "image", "index", "internal",
		"io", "iter", "log", "maps", "math", "mime", "net", "os", "path", "plugin", "reflect", "regexp", "runtime",
		"slices", "sort", "strconv", "strings", "structs", "sync", "syscall", "testing", "text", "time", "unicode",
		"unique", "unsafe", "vendor", "weak", "C":
		return true
	}
	return hasPrefix(first, "type:", "go:")
}

func highlightFunction(f storage.Function, index map[string]int, fileType string) functionHighlights {
	var h functionHighlights
	symbol := f.RecoveredName
	if symbol == "" {
		symbol = f.Name
	}
	switch symbol {
	case "entry", "_start", "main", "main.main", "WinMain", "wWinMain", "DllMain", "DllEntryPoint", "start", "_main", "mainCRTStartup", "wmain":
		h.entry = "Known entry-point name: " + symbol
	default:
		if suffix := goInitSuffix.FindStringIndex(symbol); suffix != nil {
			pkg := f.Package
			if pkg == "" {
				pkg = symbol[:suffix[0]]
			}
			if !f.StandardLibrary && !standardGoPackage(pkg) {
				h.entry = "Go initialization function: " + symbol
			}
		} else if index[f.Name] == 0 && hasPrefix(symbol, "entry", "main") {
			h.entry = "Entry-point name prefix with no callers in this payload"
		}
	}

	seen := make(map[string]bool, len(f.Callees))
	internal := 0
	for _, name := range f.Callees {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		_, local := index[name]
		if local {
			internal++
		}
		if !trivialCall(name) && (!local || interestingCall(name)) {
			h.External = append(h.External, name)
		}
	}

	info := scanFunctionCode(f.Code, fileType)
	h.Notable = info.examples
	if info.syscall && !slices.Contains(h.External, "syscall") {
		h.External = append(h.External, "syscall")
	}
	if !f.StandardLibrary && !hasPrefix(symbol, "runtime.", "__libc_") {
		lines := nonemptyLines(f.Code)
		if lines >= 35 && (info.control || len(seen) >= 5 || internal >= 3) {
			h.deep = fmt.Sprintf("%d non-empty lines, %d distinct callees (%d internal)", lines, len(seen), internal)
			if info.control {
				h.deep += "; contains a branch or loop"
			}
		}
	}
	return h
}

func nonemptyLines(code string) int {
	n := 0
	for line := range strings.SplitSeq(code, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

func trivialCall(name string) bool {
	switch name {
	case "__stack_chk_fail", "runtime.newobject", "memcpy", "memset", "memmove", "strlen", "strcmp", "malloc", "free", "calloc", "realloc", "abort", "exit", "_exit":
		return true
	}
	return hasPrefix(name, "runtime.morestack", "runtime.gcWriteBarrier", "runtime.panic")
}

func interestingCall(name string) bool {
	switch name {
	case "socket", "connect", "bind", "listen", "accept", "send", "sendto", "recv", "recvfrom", "getaddrinfo", "gethostbyname", "inet_addr",
		"execve", "execvp", "execl", "system", "popen", "fork", "vfork", "clone", "ptrace", "dlopen", "dlsym", "mmap", "mprotect",
		"open", "openat", "fopen", "unlink", "chmod", "chown", "kill", "syscall", "WinExec":
		return true
	}
	return hasPrefix(name, "curl_", "SSL_", "net.", "net/http.", "os/exec.", "syscall.", "crypto/", "http.",
		"CreateProcess", "VirtualAlloc", "ShellExecute", "URLDownloadToFile", "InternetOpen", "WSA")
}

func hasPrefix(s string, prefixes ...string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

type codeHighlights struct {
	examples         []string
	control, syscall bool
}

func scanFunctionCode(code, fileType string) codeHighlights {
	lang := codeSyntax(fileType)
	var info codeHighlights
	var notable, readable []string
	for at := 0; at < len(code); {
		size, class, _ := lang.token(code, at, "", nil)
		start := at
		text := code[at : at+size]
		at += size
		switch class {
		case tokKeyword:
			switch text {
			case "for", "while", "do", "if", "switch":
				info.control = true
			}
		case tokFunc:
			info.syscall = info.syscall || text == "syscall" && !memberAccessBefore(code[:start])
		case tokString, tokComment:
			example := notableText(text, class)
			if example == "" || slices.Contains(notable, example) || slices.Contains(readable, example) {
				continue
			}
			if highInterestText(example) {
				if len(notable) < 5 {
					notable = append(notable, example)
				}
			} else if len(readable) < 5 {
				readable = append(readable, example)
			}
		}
	}
	info.examples = append(notable, readable[:min(len(readable), 5-len(notable))]...)
	return info
}

var formatOnly = regexp.MustCompile(`^(?:\s|%[-+# 0-9.*hljztL]*[diouxXeEfFgGaAcspn%])+$`)

func notableText(text, class string) string {
	if class == tokString {
		if _, closed := quotedEnd(text); text[0] != '"' || !closed {
			return ""
		}
		if value, err := strconv.Unquote(text); err == nil {
			text = value
		} else {
			text = text[1 : len(text)-1]
		}
	} else {
		text = strings.TrimSpace(strings.TrimSuffix(text, "*/"))
		text = strings.TrimSpace(strings.TrimLeft(text, "/*#"))
		if hasPrefix(strings.ToLower(text), "file:", "warning:") {
			return ""
		}
	}
	text = strings.TrimSpace(text)
	if len(text) < 4 || formatOnly.MatchString(text) {
		return ""
	}
	var letters bool
	for _, c := range text {
		if (c < ' ' || c > '~') && c != '\t' && c != '\r' && c != '\n' {
			return ""
		}
		letters = letters || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
	}
	if !highInterestText(text) && (len(text) < 8 || !letters) {
		return ""
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 180 {
		text = text[:177] + "..."
	}
	return text
}

var interestText = regexp.MustCompile(`(?i)(://|(?:^|\s)(?:[/~]|[a-z]:\\)\S|\b(?:stratum|xmrig|monero|mining|miner|botnet|c2|curl|wget|bash|sh|chmod|powershell)\b)`)

func highInterestText(text string) bool {
	return interestText.MatchString(text) || net.ParseIP(text) != nil
}
