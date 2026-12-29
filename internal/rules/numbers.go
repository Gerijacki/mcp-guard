package rules

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// A number or a boolean cannot carry a payload, so what is read only to convert it is not a use
// of the value: in `resize ${Number(width)}` nothing of width's text survives.
var numericRe = map[source.Language]*regexp.Regexp{
	source.TypeScript: regexp.MustCompile(`(?:^|[^\w$.])(?:Number(?:\.parse(?:Int|Float))?|parseInt|parseFloat|Boolean)\s*\(`),
	source.Python:     regexp.MustCompile(`(?:^|[^\w.])(?:int|float|bool|len)\s*\(`),
	source.Go:         regexp.MustCompile(`\bstrconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)\s*\(`),
}

// maskNumbers blanks the arguments of the numeric conversions in text.
func maskNumbers(text string, lang source.Language) string {
	re := numericRe[lang]
	if re == nil || !strings.Contains(text, "(") {
		return text
	}
	for _, loc := range re.FindAllStringIndex(text, -1) {
		open := loc[1] - 1
		end := source.MatchClose(text, open, lang)
		if end < 0 {
			continue
		}
		text = text[:open+1] + strings.Repeat(" ", end-open-1) + text[end:]
	}
	return text
}
