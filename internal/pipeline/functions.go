package pipeline

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/twosdai/crawler/internal/storage"
)

const (
	maxFunctionExportBytes = 8 << 20
	maxFunctions           = 5000
)

// readFunctions parses the sandbox's function export. The container controls the
// file, so only a bounded regular file is read and malformed records are skipped.
func readFunctions(path string) []storage.Function {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(io.LimitReader(f, maxFunctionExportBytes))
	scanner.Buffer(nil, maxFunctionExportBytes)
	var functions []storage.Function
	seen := make(map[string]bool)
	for len(functions) < maxFunctions && scanner.Scan() {
		var function storage.Function
		if json.Unmarshal(scanner.Bytes(), &function) != nil || function.Name == "" || seen[function.Name] {
			continue
		}
		seen[function.Name] = true
		functions = append(functions, function)
	}
	return functions
}

var (
	cComment = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	cLiteral = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'`)
	// One pattern, so whichever of a comment or literal starts first wins.
	cNonCode     = regexp.MustCompile(`(?s:/\*.*?\*/)|//[^\n]*|` + cLiteral.String())
	cCall        = regexp.MustCompile(`([A-Za-z_~][A-Za-z0-9_.:~@]*)\s*\(`)
	cAutoAddress = regexp.MustCompile(`^(?:thunk_)?FUN_([0-9a-fA-F]+)$`)
	cKeywords    = []string{"if", "for", "while", "switch", "return", "sizeof", "do", "else", "case"}
)

// ParseDecompiledC splits Ghidra's concatenated C output into functions, for
// payloads that have no structured export. Ghidra puts each body's braces alone
// in the first column.
func ParseDecompiledC(text string) []storage.Function {
	var functions []storage.Function
	seen := make(map[string]int)
	var header, body []string
	inBody := false
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		switch {
		case !inBody && line == "{":
			inBody = true
			body = append(body[:0], line)
		case !inBody:
			header = append(header, line)
		case line != "}":
			body = append(body, line)
		default:
			body = append(body, line)
			inBody = false
			declaration := cComment.ReplaceAllString(strings.Join(header, "\n"), "")
			match := cCall.FindStringSubmatch(declaration)
			if match != nil && len(functions) < maxFunctions {
				name := match[1]
				seen[name]++
				if seen[name] > 1 {
					name += "#" + strconv.Itoa(seen[name])
				}
				function := storage.Function{Name: name, Callees: calledNames(strings.Join(body, "\n")),
					Code: strings.TrimSpace(strings.Join(header, "\n")) + "\n\n" + strings.Join(body, "\n")}
				if address := cAutoAddress.FindStringSubmatch(match[1]); address != nil {
					function.Address = address[1]
				}
				functions = append(functions, function)
			}
			header = header[:0]
		}
	}
	return functions
}

func calledNames(body string) []string {
	body = cNonCode.ReplaceAllString(body, " ")
	var names []string
	for _, match := range cCall.FindAllStringSubmatch(body, -1) {
		if !slices.Contains(cKeywords, match[1]) {
			names = append(names, match[1])
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}
