package source

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// This file contains a deliberately small, language-aware lexer. It is not a parser:
// it only knows enough about strings, comments and brackets to find matching
// delimiters, split call arguments and group lines into statements.

func isQuote(c byte, lang Language) bool {
	switch lang {
	case Python:
		return c == '"' || c == '\''
	case TypeScript, Go:
		return c == '"' || c == '\'' || c == '`'
	}
	return c == '"' || c == '\''
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isIdentChar(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// SkipSpace returns the first offset >= i that is not whitespace (newlines included).
func SkipSpace(s string, i int) int { return skipSpace(s, i) }

func skipSpace(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

// skipComment returns the offset just past a comment starting at i. The trailing
// newline of a line comment is not consumed.
func skipComment(s string, i int, lang Language) (int, bool) {
	switch lang {
	case Python, YAML, TOML, Env:
		if s[i] == '#' {
			if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
				return i + j, true
			}
			return len(s), true
		}
	case TypeScript, Go, JSON:
		if i+1 < len(s) && s[i] == '/' {
			switch s[i+1] {
			case '/':
				if j := strings.IndexByte(s[i:], '\n'); j >= 0 {
					return i + j, true
				}
				return len(s), true
			case '*':
				if j := strings.Index(s[i+2:], "*/"); j >= 0 {
					return i + 2 + j + 2, true
				}
				return len(s), true
			}
		}
	}
	return i, false
}

// isLiteral reports whether a string or regular expression literal starts at i: text in
// which quotes and brackets do not count.
func isLiteral(s string, i int, lang Language) bool {
	return isQuote(s[i], lang) || (lang == TypeScript && s[i] == '/' && regexEnd(s, i) > 0)
}

// regexEnd returns the offset just past the JavaScript regular expression literal that
// starts at i, or -1 when the "/" there is a division, a comment or a JSX tag.
func regexEnd(s string, i int) int {
	if i+1 >= len(s) || s[i+1] == '/' || s[i+1] == '*' || s[i+1] == '>' || !regexAllowed(s, i) {
		return -1
	}
	class := false
	for j := i + 1; j < len(s) && s[j] != '\n'; j++ {
		switch s[j] {
		case '\\':
			j++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return j + 1
			}
		}
	}
	return -1
}

// regexAllowed reports whether an expression may start at i, judging by what precedes it.
func regexAllowed(s string, i int) bool {
	j := i - 1
	for j >= 0 && isSpace(s[j]) {
		j--
	}
	if j < 0 || strings.IndexByte("(,=:[!&|?{;+-*%~^", s[j]) >= 0 {
		return true
	}
	if s[j] == '>' {
		return j > 0 && s[j-1] == '=' // an arrow body; "a > /x/" is not written
	}
	end := j + 1
	for j >= 0 && isIdentChar(s[j]) {
		j--
	}
	switch s[j+1 : end] {
	case "return", "typeof", "case", "yield", "await", "in", "of", "new", "delete", "void", "throw", "else":
		return j < 0 || s[j] != '.'
	}
	return false
}

// skipString returns the offset just past the string or regular expression literal that
// starts at i.
func skipString(s string, i int, lang Language) int {
	q := s[i]
	if q == '/' {
		return regexEnd(s, i)
	}
	if lang == Python && i+2 < len(s) && s[i+1] == q && s[i+2] == q {
		triple := s[i : i+3]
		for j := i + 3; j < len(s); j++ {
			if s[j] == '\\' {
				j++
				continue
			}
			if strings.HasPrefix(s[j:], triple) {
				return j + 3
			}
		}
		return len(s)
	}
	rawGo := lang == Go && q == '`'
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		switch {
		case c == '\\' && !rawGo:
			j++
		case c == q:
			return j + 1
		case q == '`' && lang == TypeScript && c == '$' && j+1 < len(s) && s[j+1] == '{':
			end := MatchClose(s, j+1, lang)
			if end < 0 {
				return len(s)
			}
			j = end
		case c == '\n' && q != '`':
			return j // unterminated single-line string: stop at end of line
		}
	}
	return len(s)
}

// MatchClose returns the offset of the bracket matching the one at open, skipping
// strings and comments, or -1 if it is unbalanced.
func MatchClose(s string, open int, lang Language) int {
	depth := 0
	for i := open; i < len(s); {
		c := s[i]
		if end, ok := skipComment(s, i, lang); ok {
			i = end
			continue
		}
		if isLiteral(s, i, lang) {
			i = skipString(s, i, lang)
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
		i++
	}
	return -1
}

// Segment is a half-open byte range [Start, End) of a larger string.
type Segment struct{ Start, End int }

// Text returns the trimmed text of the segment.
func (sg Segment) Text(s string) string { return strings.TrimSpace(s[sg.Start:sg.End]) }

// SplitArgs splits s[start:end] on top-level commas (e.g. the inside of a call's parentheses).
func SplitArgs(s string, start, end int, lang Language) []Segment {
	var out []Segment
	depth, segStart := 0, start
	for i := start; i < end; {
		c := s[i]
		if e, ok := skipComment(s, i, lang); ok {
			i = e
			continue
		}
		if isLiteral(s, i, lang) {
			i = skipString(s, i, lang)
			continue
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, Segment{segStart, i})
				segStart = i + 1
			}
		}
		i++
	}
	if strings.TrimSpace(s[segStart:end]) != "" {
		out = append(out, Segment{segStart, end})
	}
	return out
}

// ParseStringLiteral parses the string literal starting at (or after whitespace from)
// offset i. It handles Python prefixes/triple quotes/implicit concatenation,
// "a" + "b" concatenation, and escape sequences. It returns the decoded value and the
// offset just past the literal.
func ParseStringLiteral(s string, i int, lang Language) (string, int, bool) {
	i = skipSpace(s, i)
	if i >= len(s) {
		return "", i, false
	}
	if lang == Python && s[i] == '(' {
		if close := MatchClose(s, i, lang); close > 0 {
			if v, e, ok := ParseStringLiteral(s, i+1, lang); ok && skipSpace(s, e) == close {
				return v, close + 1, true
			}
		}
		return "", i, false
	}
	var sb strings.Builder
	found := false
	for {
		j := skipSpace(s, i)
		k, raw := j, false
		if lang == Python {
			for k < len(s) && k-j < 2 && strings.IndexByte("rRbBfFuU", s[k]) >= 0 {
				if s[k] == 'r' || s[k] == 'R' {
					raw = true
				}
				k++
			}
		}
		if k >= len(s) || !isQuote(s[k], lang) || (lang == Go && s[k] == '\'') {
			break
		}
		end := skipString(s, k, lang)
		q := 1
		if lang == Python && k+2 < len(s) && s[k+1] == s[k] && s[k+2] == s[k] {
			q = 3
		}
		inner := ""
		if end-q >= k+q {
			inner = s[k+q : end-q]
		}
		if raw || (lang == Go && s[k] == '`') {
			sb.WriteString(inner)
		} else {
			sb.WriteString(Unescape(inner))
		}
		found = true
		i = end
		n := skipSpace(s, i)
		if n < len(s) && s[n] == '+' {
			i = n + 1
			continue
		}
		if lang == Python {
			continue // implicit concatenation: "a" "b"
		}
		break
	}
	if !found {
		return "", i, false
	}
	return sb.String(), i, true
}

// Unescape decodes common backslash escapes shared by Python, JS and Go, including
// \uXXXX (with UTF-16 surrogate pairs), \u{...}, \UXXXXXXXX and \xXX.
func Unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '\n':
			// line continuation
		case 'x':
			if r, ok := hexRune(s, i+1, 2); ok {
				b.WriteRune(r)
				i += 2
			} else {
				b.WriteByte('x')
			}
		case 'U':
			if r, ok := hexRune(s, i+1, 8); ok {
				b.WriteRune(r)
				i += 8
			} else {
				b.WriteByte('U')
			}
		case 'u':
			if i+1 < len(s) && s[i+1] == '{' {
				if end := strings.IndexByte(s[i:], '}'); end > 0 {
					if v, err := strconv.ParseUint(s[i+2:i+end], 16, 32); err == nil {
						b.WriteRune(rune(v))
						i += end
						continue
					}
				}
			}
			r, ok := hexRune(s, i+1, 4)
			if !ok {
				b.WriteByte('u')
				continue
			}
			i += 4
			if utf16.IsSurrogate(r) && i+6 < len(s)+1 && strings.HasPrefix(s[i+1:], `\u`) {
				if r2, ok := hexRune(s, i+3, 4); ok {
					if dec := utf16.DecodeRune(r, r2); dec != '�' {
						r = dec
						i += 6
					}
				}
			}
			b.WriteRune(r)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func hexRune(s string, i, n int) (rune, bool) {
	if i+n > len(s) {
		return 0, false
	}
	v, err := strconv.ParseUint(s[i:i+n], 16, 32)
	if err != nil {
		return 0, false
	}
	return rune(v), true
}

// Stmt is a logical statement: one or more physical lines joined while brackets are open.
type Stmt struct {
	Text    string // comments removed
	Line    int    // first line
	EndLine int
	Indent  int // byte column of the first character (statements at the lowest Indent of a body are top-level)
}

// Statements groups lines [startLine, endLine] into logical statements. Comments are
// stripped, multi-line calls are joined, and JS/Go block braces act as separators so
// that each statement inside a function body stays separate.
func (f *File) Statements(startLine, endLine int) []Stmt {
	return f.StatementsIn(f.LineStart(startLine), f.LineEnd(endLine))
}

// StatementsIn is like Statements for the byte range [start, end).
func (f *File) StatementsIn(start, end int) []Stmt {
	s, lang := f.Content, f.Language
	var (
		out       []Stmt
		b         strings.Builder
		depth     int
		stmtStart = -1
		callbacks []openCallback
		resumed   bool // the statement carries on a call after one of its callbacks
	)
	flush := func(at int) {
		if text := strings.TrimSpace(b.String()); text != "" && stmtStart >= 0 {
			line := f.LineAt(stmtStart)
			out = append(out, Stmt{Text: text, Line: line, EndLine: f.LineAt(at), Indent: stmtStart - f.LineStart(line)})
		}
		b.Reset()
		stmtStart, resumed = -1, false
	}
	braceBlocks := lang == TypeScript || lang == Go
	for i := start; i < end; {
		c := s[i]
		if e, ok := skipComment(s, i, lang); ok {
			b.WriteByte(' ')
			i = min(e, end)
			continue
		}
		if isLiteral(s, i, lang) {
			if stmtStart < 0 {
				stmtStart = i
			}
			e := min(skipString(s, i, lang), end)
			b.WriteString(s[i:e])
			i = e
			continue
		}
		if c == '\\' && i+1 < end && s[i+1] == '\n' {
			b.WriteByte(' ')
			i += 2
			continue
		}
		switch c {
		case '{':
			if braceBlocks && depth == 0 && isBlockBrace(s, i, lang) {
				b.WriteByte('{')
				flush(i)
				i++
				if n := len(callbacks); n > 0 {
					callbacks[n-1].blocks++
				}
				continue
			}
			if lang == TypeScript && depth > 0 && opensCallbackBody(b.String(), s[i+1:end], resumed) {
				callbacks = append(callbacks, openCallback{depth: depth})
				depth = 0
				b.WriteByte('{')
				flush(i)
				i++
				continue
			}
			depth++
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case '}':
			if depth > 0 {
				depth--
			} else if braceBlocks {
				flush(i)
				n := len(callbacks)
				if n == 0 || callbacks[n-1].blocks > 0 {
					if n > 0 {
						callbacks[n-1].blocks--
					}
					i++
					continue
				}
				// The end of a callback body: back inside the call that was given it.
				depth, callbacks = callbacks[n-1].depth, callbacks[:n-1]
				resumed = true
			}
		case '\n':
			if depth == 0 && (lang != TypeScript || !continuesTernary(s[i+1:end])) {
				flush(i)
				i++
				continue
			}
		case ';':
			if depth == 0 && lang != Python {
				flush(i)
				i++
				continue
			}
		}
		if stmtStart < 0 && !isSpace(c) {
			stmtStart = i
		}
		b.WriteByte(c)
		i++
	}
	flush(end)
	return out
}

// openCallback is a callback body being read statement by statement.
type openCallback struct {
	depth  int // brackets open around it
	blocks int // blocks open inside it
}

// A statement that is a call, not an assignment: return wrap(..., await retry(...
var bareCallRe = regexp.MustCompile(`^(?:(?:return|await|void)\s+)*(?:new\s+)?\.?[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$#][\w$]*)*\s*(?:<[^()]*>)?\(`)

// opensCallbackBody reports whether the "{" that follows stmt starts the body of an arrow
// function given to a bare call. An assigned call is left whole: what its callback does to a
// value is what the variable gets.
func opensCallbackBody(stmt, rest string, resumed bool) bool {
	line, _, _ := strings.Cut(rest, "\n")
	return strings.TrimSpace(line) == "" && strings.HasSuffix(strings.TrimSpace(stmt), "=>") &&
		(resumed || bareCallRe.MatchString(strings.TrimSpace(stmt)))
}

// continuesTernary reports whether the next line carries on a conditional expression:
// it starts with "?" or ":".
func continuesTernary(rest string) bool {
	rest = strings.TrimLeft(rest, " \t\r\n")
	return rest != "" && (rest[0] == '?' || rest[0] == ':')
}

// isBlockBrace guesses whether the '{' at i opens a code block (function body, if, for…)
// rather than an object/composite literal: it must end the line and follow ')' or a
// space-separated keyword/expression, but not '=', ':', ',', '(' or `return`. The exception
// for ':' is a switch label, `case x: {`.
func isBlockBrace(s string, i int, lang Language) bool {
	j := i + 1
	for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r') {
		j++
	}
	if j < len(s) && s[j] != '\n' {
		if _, ok := skipComment(s, j, lang); !ok {
			return false
		}
	}
	k := i - 1
	if k < 0 {
		return true
	}
	if s[k] != ' ' && s[k] != '\t' && s[k] != ')' {
		return false // Go composite literal: Type{
	}
	for k >= 0 && (s[k] == ' ' || s[k] == '\t') {
		k--
	}
	if k < 0 {
		return true
	}
	if s[k] == ':' && isSwitchLabel(s[strings.LastIndexByte(s[:k], '\n')+1:k]) {
		return true
	}
	if strings.IndexByte("=:,([?&|", s[k]) >= 0 {
		return false
	}
	w := k
	for w >= 0 && isIdentChar(s[w]) {
		w--
	}
	return s[w+1:k+1] != "return"
}

// isSwitchLabel reports whether the text of a line up to a ':' is a `case` or `default` label.
func isSwitchLabel(label string) bool {
	label = strings.TrimSpace(label)
	return label == "default" || strings.HasPrefix(label, "case ")
}

// ContainsIdent reports whether name occurs in text as a standalone identifier that is
// not an attribute access (so "os.path" does not match "path").
func ContainsIdent(text, name string) bool {
	return IdentIndex(text, name) >= 0
}

// IdentIndex returns the offset of the first standalone occurrence of name in text, or -1.
func IdentIndex(text, name string) int {
	if name == "" {
		return -1
	}
	for off := 0; off < len(text); {
		i := strings.Index(text[off:], name)
		if i < 0 {
			return -1
		}
		i += off
		// x.name reads a property of x, while ...name spreads name itself.
		before := i == 0 || (!isIdentChar(text[i-1]) && text[i-1] != '.') || strings.HasSuffix(text[:i], "...")
		after := i+len(name) >= len(text) || !isIdentChar(text[i+len(name)])
		if before && after {
			return i
		}
		off = i + len(name)
	}
	return -1
}

var identRe = regexp.MustCompile(`[A-Za-z_$][\w$]*`)

// Identifiers returns all identifier-like tokens in text.
func Identifiers(text string) []string { return identRe.FindAllString(text, -1) }

// Indent returns the indentation width of a line (tabs count as 4).
func Indent(line string) int {
	n := 0
	for _, c := range line {
		switch c {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

// MaskMultilineStrings blanks the contents of string literals that span several lines (Python
// docstrings, multi-line template literals) and leaves single-line strings and comments alone.
// Such blocks are documentation or embedded text far more often than configuration.
func MaskMultilineStrings(s string, lang Language) string {
	var b []byte
	for i := 0; i < len(s); {
		if end, ok := skipComment(s, i, lang); ok {
			i = end
			continue
		}
		if isLiteral(s, i, lang) {
			end := skipString(s, i, lang)
			if end > i+2 && strings.Contains(s[i:end], "\n") {
				if b == nil {
					b = []byte(s)
				}
				for j := i + 1; j < end-1; j++ {
					if b[j] != '\n' {
						b[j] = ' '
					}
				}
			}
			i = end
			continue
		}
		i++
	}
	if b == nil {
		return s
	}
	return string(b)
}

// MaskStrings returns s with the contents of string literals replaced by spaces (quotes and
// newlines kept, offsets unchanged). Comments are not touched. Rules use it to look for code
// constructs without matching the text of messages, regular expressions or documentation.
func MaskStrings(s string, lang Language) string {
	var b []byte
	for i := 0; i < len(s); {
		if end, ok := skipComment(s, i, lang); ok {
			i = end
			continue
		}
		if isLiteral(s, i, lang) {
			end := skipString(s, i, lang)
			if end > i+2 {
				if b == nil {
					b = []byte(s)
				}
				for j := i + 1; j < end-1; j++ {
					if b[j] != '\n' {
						b[j] = ' '
					}
				}
			}
			i = end
			continue
		}
		i++
	}
	if b == nil {
		return s
	}
	return string(b)
}

// MaskProse is MaskStrings for the literals that read as a sentence only: three words or more
// and nothing interpolated. A message about an allowlist is not one, but a host, a key or a
// pattern inside quotes can still be part of a check.
func MaskProse(s string, lang Language) string {
	var b []byte
	for i := 0; i < len(s); {
		if end, ok := skipComment(s, i, lang); ok {
			i = end
			continue
		}
		if !isLiteral(s, i, lang) {
			i++
			continue
		}
		end := skipString(s, i, lang)
		if end <= i {
			i++
			continue
		}
		if text := s[i:end]; end > i+2 && !strings.Contains(text, "{") && len(strings.Fields(text)) >= 3 {
			if b == nil {
				b = []byte(s)
			}
			for j := i + 1; j < end-1; j++ {
				if b[j] != '\n' {
					b[j] = ' '
				}
			}
		}
		i = end
	}
	if b == nil {
		return s
	}
	return string(b)
}

// MaskComments blanks the comments of s. Unlike File.Code it keeps no cache, so it is safe
// on the content of a file that another goroutine is working on.
func MaskComments(s string, lang Language) string { return maskComments(s, lang) }

// maskComments returns s with every comment replaced by spaces (newlines kept), so that
// byte offsets and line numbers are unchanged. String literals are preserved.
func maskComments(s string, lang Language) string {
	var b []byte
	for i := 0; i < len(s); {
		if end, ok := skipComment(s, i, lang); ok {
			if b == nil {
				b = []byte(s)
			}
			for j := i; j < end; j++ {
				if b[j] != '\n' {
					b[j] = ' '
				}
			}
			i = end
			continue
		}
		if isLiteral(s, i, lang) {
			i = skipString(s, i, lang)
			continue
		}
		i++
	}
	if b == nil {
		return s
	}
	return string(b)
}
