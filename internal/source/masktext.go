package source

import "strings"

// MaskStringText blanks the text of string literals and keeps the code inside them: ${x} in a
// JavaScript template and {x} in a Python f-string. Offsets are unchanged. Rules use it to ask
// whether a variable is used: "report.txt" does not use a variable called report.
func MaskStringText(s string, lang Language) string {
	b := []byte(s)
	maskText(s, b, 0, len(s), lang)
	return string(b)
}

// maskText blanks in b the literal text found in s[from:to].
func maskText(s string, b []byte, from, to int, lang Language) {
	for i := from; i < to; {
		if end, ok := skipComment(s, i, lang); ok {
			i = end
			continue
		}
		if !isLiteral(s, i, lang) {
			i++
			continue
		}
		end := min(skipString(s, i, lang), to)
		width, closed := 1, end > i+1 && s[end-1] == s[i]
		if lang == Python && i+2 < to && s[i+1] == s[i] && s[i+2] == s[i] {
			width, closed = 3, end >= i+6 && s[end-1] == s[i]
		}
		stop := end
		if closed {
			stop = end - width
		}
		maskLiteral(s, b, i+width, stop, lang, interpolation(s, i, lang))
		i = max(end, i+1)
	}
}

// interpolation returns what opens a piece of code inside the literal at i, or "".
func interpolation(s string, i int, lang Language) string {
	switch {
	case lang == TypeScript && s[i] == '`':
		return "${"
	case lang == Python:
		for j := i - 1; j >= 0 && strings.IndexByte("rRbBuUfF", s[j]) >= 0; j-- {
			if s[j] == 'f' || s[j] == 'F' {
				return "{"
			}
		}
	}
	return ""
}

func maskLiteral(s string, b []byte, from, to int, lang Language, open string) {
	for i := from; i < to; i++ {
		switch {
		case s[i] == '\\' && i+1 < to:
			b[i] = ' '
			i++
		case open == "{" && (strings.HasPrefix(s[i:to], "{{") || strings.HasPrefix(s[i:to], "}}")):
			b[i] = ' '
			i++
		case open != "" && strings.HasPrefix(s[i:to], open):
			brace := i + len(open) - 1
			end := MatchClose(s[:to], brace, lang)
			if end < 0 {
				end = to
			}
			maskText(s, b, brace+1, end, lang)
			i = end
			continue
		}
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
}
