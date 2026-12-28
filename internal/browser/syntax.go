package browser

import (
	"regexp"
	"strings"
)

const (
	tokComment = "tok-com"
	tokString  = "tok-str"
	tokPre     = "tok-pre"
	tokNumber  = "tok-num"
	tokKeyword = "tok-kw"
	tokType    = "tok-type"
	tokFunc    = "tok-fn"
)

type syntax struct {
	keywords, types string
	hashComment     bool
	preprocessor    bool
}

func codeSyntax(fileType string) syntax {
	switch fileType {
	case "java_jar":
		return syntax{
			keywords: " abstract assert break case catch class continue default do else enum extends final finally for if implements import instanceof interface native new null package private protected public record return static super switch synchronized this throw throws transient try var volatile while yield true false ",
			types:    " boolean byte char double float int long short void String Object ",
		}
	case "bash", "sh", "shell", "script", "perl", "powershell", "php":
		return syntax{
			keywords:    " if then elif else fi for in while until do done case esac function select time return exit break continue local export readonly unset ",
			hashComment: true,
		}
	case "python":
		return syntax{
			keywords:    " and as assert async await break case class continue def del elif else except False finally for from global if import in is lambda match None nonlocal not or pass raise return True try while with yield ",
			types:       " bool bytes dict float int list object set str tuple ",
			hashComment: true,
		}
	default:
		return syntax{
			keywords:     " auto break case const continue default do else enum extern for goto if register restrict return sizeof static struct switch typedef union volatile while _Alignas _Alignof _Atomic _Generic _Static_assert _Thread_local __attribute__ ",
			types:        " bool char double float int long short signed unsigned void _Bool byte word dword qword uchar ushort uint ulong ulonglong undefined undefined1 undefined2 undefined3 undefined4 undefined5 undefined6 undefined7 undefined8 size_t ssize_t intptr_t uintptr_t int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t ",
			preprocessor: true,
		}
	}
}

var (
	numberToken   = regexp.MustCompile(`^(?:0[xX](?:[0-9a-fA-F]+(?:\.[0-9a-fA-F]*)?|\.[0-9a-fA-F]+)(?:[pP][+-]?[0-9]+)?|0[bB][01]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)[uUlLfFdD]*`)
	qualifiedName = regexp.MustCompile(`^(?:[A-Za-z0-9_~.-]+/)*(?:[A-Za-z_~][A-Za-z0-9_~-]*\.)*[A-Za-z_~][A-Za-z0-9_~]*(?:\.(?:\(\*[A-Za-z_][A-Za-z0-9_]*\)\.)?[A-Za-z_~][A-Za-z0-9_~]*|::?[A-Za-z_~][A-Za-z0-9_~]*)*`)
)

func digit(c byte) bool { return '0' <= c && c <= '9' }

func wordStart(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || c == '$' || c == '~'
}

func wordPart(c byte) bool { return wordStart(c) || digit(c) }

func memberAccessBefore(prefix string) bool {
	prefix = strings.TrimRight(prefix, " \t\r\n")
	return strings.HasSuffix(prefix, ".") || strings.HasSuffix(prefix, "->")
}

func lineEnd(s string) int {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return i
	}
	return len(s)
}

func quotedEnd(s string) (int, bool) {
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
			}
		case s[0]:
			return i + 1, true
		case '\n':
			return i, false
		}
	}
	return len(s), false
}

func (lang syntax) token(code string, at int, self string, urls map[string]string) (int, string, string) {
	s := code[at:]
	switch {
	case strings.HasPrefix(s, "//"), lang.hashComment && s[0] == '#':
		return lineEnd(s), tokComment, ""
	case strings.HasPrefix(s, "/*"):
		if end := strings.Index(s[2:], "*/"); end >= 0 {
			return end + 4, tokComment, ""
		}
		return len(s), tokComment, ""
	case s[0] == '"' || s[0] == '\'':
		end, _ := quotedEnd(s)
		return end, tokString, ""
	case lang.preprocessor && s[0] == '#':
		start := strings.LastIndexByte(code[:at], '\n') + 1
		if strings.TrimSpace(code[start:at]) == "" {
			end := lineEnd(s)
			for end < len(s) && strings.HasSuffix(strings.TrimSuffix(s[:end], "\r"), "\\") {
				end += 1 + lineEnd(s[end+1:])
			}
			return end, tokPre, ""
		}
	case digit(s[0]) || s[0] == '.' && len(s) > 1 && digit(s[1]):
		if match := numberToken.FindStringIndex(s); match != nil {
			return match[1], tokNumber, ""
		}
	case wordStart(s[0]):
		end := 1
		for end < len(s) && wordPart(s[end]) {
			end++
		}
		if len(urls) > 0 && end < len(s) && strings.ContainsRune("./:-", rune(s[end])) {
			if match := qualifiedName.FindString(s); match != "" && urls[match] != "" {
				end = len(match)
			}
		}
		word := s[:end]
		key := " " + word + " "
		switch {
		case word != self && urls[word] != "" && !memberAccessBefore(code[:at]):
			return end, tokFunc, urls[word]
		case strings.Contains(lang.keywords, key):
			return end, tokKeyword, ""
		case strings.Contains(lang.types, key):
			return end, tokType, ""
		case strings.HasPrefix(strings.TrimLeft(s[end:], " \t\r\n"), "("):
			return end, tokFunc, ""
		default:
			return end, "", ""
		}
	}
	return 1, "", ""
}

func highlightCode(code, fileType, self string, urls map[string]string) []segment {
	lang := codeSyntax(fileType)
	var out []segment
	plain := 0
	for at := 0; at < len(code); {
		n, class, url := lang.token(code, at, self, urls)
		end := at + n
		if class != "" {
			if plain < at {
				out = append(out, segment{Text: code[plain:at]})
			}
			out = append(out, segment{Text: code[at:end], URL: url, Class: class})
			plain = end
		}
		at = end
	}
	if plain < len(code) {
		out = append(out, segment{Text: code[plain:]})
	}
	return out
}
