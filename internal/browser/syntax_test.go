package browser

import (
	"slices"
	"strings"
	"testing"
)

func TestHighlightCode(t *testing.T) {
	urls := map[string]string{"entry": "/self", "helper": "/helper", "example.org/pkg.(*Type).Run": "/run"}
	for _, tc := range []struct {
		name, fileType, code string
		want                 []segment
	}{
		{"C", "elf", "#define N 4\nundefined4 entry() {\n  /* helper\n   comment */\n  if (0x12ULL < 1.2e-4f) helper ('\\n', \"a\\\"b\");\n  example.org/pkg.(*Type).Run(); // entry\n}\n",
			[]segment{
				{Text: "#define N 4", Class: tokPre},
				{Text: "undefined4", Class: tokType}, {Text: "entry", Class: tokFunc},
				{Text: "/* helper\n   comment */", Class: tokComment},
				{Text: "if", Class: tokKeyword}, {Text: "0x12ULL", Class: tokNumber}, {Text: "1.2e-4f", Class: tokNumber},
				{Text: "helper", URL: "/helper", Class: tokFunc}, {Text: "'\\n'", Class: tokString}, {Text: "\"a\\\"b\"", Class: tokString},
				{Text: "example.org/pkg.(*Type).Run", URL: "/run", Class: tokFunc}, {Text: "// entry", Class: tokComment},
			}},
		{"Java", "java_jar", `class Example { String s = "helper"; void start() {} } // class`,
			[]segment{{Text: "class", Class: tokKeyword}, {Text: "String", Class: tokType}, {Text: `"helper"`, Class: tokString},
				{Text: "void", Class: tokType}, {Text: "start", Class: tokFunc}, {Text: "// class", Class: tokComment}}},
		{"shell", "bash", "if (helper); then echo '# text'; fi # end\n",
			[]segment{{Text: "if", Class: tokKeyword}, {Text: "helper", URL: "/helper", Class: tokFunc}, {Text: "then", Class: tokKeyword},
				{Text: "'# text'", Class: tokString}, {Text: "fi", Class: tokKeyword}, {Text: "# end", Class: tokComment}}},
		{"malformed", "elf", "\"unterminated\n/* unterminated <image>",
			[]segment{{Text: "\"unterminated", Class: tokString}, {Text: "/* unterminated <image>", Class: tokComment}}},
		{"empty", "elf", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var colored []segment
			var restored strings.Builder
			for _, part := range highlightCode(tc.code, tc.fileType, "entry", urls) {
				restored.WriteString(part.Text)
				if part.Class != "" {
					colored = append(colored, part)
				}
			}
			if restored.String() != tc.code || !slices.Equal(colored, tc.want) {
				t.Errorf("restored %q, colored %#v; want %#v", restored.String(), colored, tc.want)
			}
		})
	}
}

func TestHighlightCodeDoesNotLinkUnmatchedMembers(t *testing.T) {
	code := "ops.run(); ops->run(); ops . run(); (ops) -> run(); indexed.run(); run();"
	urls := map[string]string{"run": "/standalone", "indexed.run": "/qualified"}
	var calls []segment
	for _, s := range highlightCode(code, "elf", "", urls) {
		if s.Class == tokFunc {
			calls = append(calls, s)
		}
	}
	want := []segment{
		{Text: "run", Class: tokFunc}, {Text: "run", Class: tokFunc},
		{Text: "run", Class: tokFunc}, {Text: "run", Class: tokFunc},
		{Text: "indexed.run", URL: "/qualified", Class: tokFunc},
		{Text: "run", URL: "/standalone", Class: tokFunc},
	}
	if !slices.Equal(calls, want) {
		t.Errorf("calls = %#v; want %#v", calls, want)
	}
}

func TestNumberLinesPreservesSyntaxAndLinks(t *testing.T) {
	lines := numberLines(highlightCode("/* on\ntwo */\n\nhelper()\n", "pe", "", map[string]string{"helper": "/helper"}))
	if len(lines) != 5 || lines[4].Number != 5 || len(lines[2].Segments) != 0 || len(lines[4].Segments) != 0 {
		t.Fatalf("unexpected lines: %#v", lines)
	}
	for i, want := range []segment{{Text: "/* on", Class: tokComment}, {Text: "two */", Class: tokComment}, {}, {Text: "helper", URL: "/helper", Class: tokFunc}} {
		if want != (segment{}) && (len(lines[i].Segments) == 0 || lines[i].Segments[0] != want) {
			t.Errorf("line %d = %#v; want first segment %#v", i+1, lines[i], want)
		}
	}
}
