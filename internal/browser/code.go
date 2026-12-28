package browser

import (
	"regexp"
	"slices"
	"strings"
)

const maxSelection = 4 << 10

var selectedLinesPattern = regexp.MustCompile(`^[0-9]{1,7}(-[0-9]{1,7})?$`)

type codeLine struct {
	Number   int
	Segments []segment
}

func numberLines(segments []segment) []codeLine {
	lines := []codeLine{{Number: 1}}
	for _, part := range segments {
		for i, text := range strings.Split(part.Text, "\n") {
			if i > 0 {
				lines = append(lines, codeLine{Number: len(lines) + 1})
			}
			if text != "" {
				last := &lines[len(lines)-1]
				last.Segments = append(last.Segments, segment{Text: text, URL: part.URL, Class: part.Class})
			}
		}
	}
	return lines
}

// selection is the part of the displayed code the analyst highlighted.
type selection struct {
	Lines string `json:"lines,omitempty"`
	Code  string `json:"code"`
}

func parseSelection(code, lines string) selection {
	code = strings.ToValidUTF8(strings.ReplaceAll(code, "\r\n", "\n"), "\uFFFD")
	if strings.TrimSpace(code) == "" {
		return selection{}
	}
	if !selectedLinesPattern.MatchString(lines) {
		lines = ""
	}
	return selection{Lines: lines, Code: code}
}

// archiveFile is one source file in a decompiled archive.
type archiveFile struct{ Name, Content string }

// splitArchive separates the "// file: <path>" sections of jadx output.
func splitArchive(text string) []archiveFile {
	const marker = "// file: "
	if !strings.HasPrefix(text, marker) {
		return nil
	}
	var files []archiveFile
	for _, part := range strings.Split(text[len(marker):], "\n"+marker) {
		name, content, _ := strings.Cut(part, "\n")
		files = append(files, archiveFile{name, strings.TrimRight(content, "\n")})
	}
	return files
}

// selectListing shows the stored text of a payload without functions, one
// archive member at a time.
func (p *page) selectListing(file string) {
	if p.Payload.FileType == "java_jar" {
		p.Archive = splitArchive(p.Payload.DecompiledSummary)
	}
	if len(p.Archive) > 0 {
		index := max(0, slices.IndexFunc(p.Archive, func(f archiveFile) bool { return f.Name == file }))
		p.File = p.Archive[index].Name
	}
	if text := p.listing(); text != "" {
		p.Code = numberLines(highlightCode(text, p.Payload.FileType, "", nil))
	}
}

func (p *page) listing() string {
	for _, f := range p.Archive {
		if f.Name == p.File {
			return f.Content
		}
	}
	return p.Payload.DecompiledSummary
}
