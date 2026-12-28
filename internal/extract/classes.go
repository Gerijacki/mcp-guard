package extract

import (
	"regexp"
	"strings"

	"github.com/Gerijacki/mcp-guard/internal/source"
)

// Method calls on objects, repo.read(path), are followed when the file says which class the
// object is: it is built there, or declared with that type. Nothing is guessed from the name
// of the method alone.

var (
	pyClassRe = regexp.MustCompile(`^([ \t]*)class[ \t]+([A-Za-z_]\w*)`)
	// repo = Repo(...), self.repo = Repo(...), and annotations such as repo: Repo
	pyBuiltRe     = regexp.MustCompile(`(?m)^[ \t]*((?:self\.)?[A-Za-z_]\w*)[ \t]*(?::[ \t]*[\w.\[\]]+[ \t]*)?=[ \t]*(?:[a-z_]\w*\.)*([A-Z]\w*)[ \t]*\(`)
	pyAnnotatedRe = regexp.MustCompile(`(?:^|[(,])[ \t]*((?:self\.)?[A-Za-z_]\w*)[ \t]*:[ \t]*([A-Z]\w*)[ \t]*(?:[,)=]|$)`)

	// const repo = new Repo(), this.repo = new Repo()
	tsBuiltRe = regexp.MustCompile(`((?:this\.)?[A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[A-Z][\w$]*[ \t]*)?=[ \t]*new[ \t]+([A-Z][\w$]*)`)
	// class members: "private repo = new Repo()", "repo: Repo;" and constructor shorthand
	// "private readonly repo: Repo"
	tsFieldBuiltRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:private|public|protected|readonly|static)[ \t]+)*([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[A-Z][\w$]*[ \t]*)?=[ \t]*new[ \t]+([A-Z][\w$]*)`)
	tsFieldTypedRe = regexp.MustCompile(`(?:private|public|protected|readonly)[ \t]+(?:readonly[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*[?!]?:[ \t]*([A-Z][\w$]*)`)
	tsMethodRe     = regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|private|protected|override|async|readonly)[ \t]+)*\*?[ \t]*(#?[A-Za-z_$][\w$]*)[ \t]*(?:<[^>(]*>)?[ \t]*\(`)
)

// pyClasses records the class of each method.
func pyClasses(f *source.File) {
	type class struct {
		indent int
		name   string
	}
	var stack []class
	classAt := map[int]string{} // line of a def -> class
	for n, line := range strings.Split(f.Skeleton(), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		indent := source.Indent(line)
		// A line at or left of a class statement ends that class. Closing brackets of a
		// multi-line signature are not statements.
		if t[0] != ')' && t[0] != ']' {
			for len(stack) > 0 && indent <= stack[len(stack)-1].indent {
				stack = stack[:len(stack)-1]
			}
		}
		if m := pyClassRe.FindStringSubmatch(line); m != nil {
			stack = append(stack, class{indent, m[2]})
		} else if len(stack) > 0 {
			classAt[n+1] = stack[len(stack)-1].name
		}
	}
	for i := range f.Funcs {
		f.Funcs[i].Class = classAt[f.Funcs[i].Line]
	}
}

// types collects name -> class pairs, dropping the names seen with two classes.
type types map[string]string

func (t types) add(name, class string) {
	if old, ok := t[name]; ok && old != class {
		class = ""
	}
	t[name] = class
}

func (t types) collect(re *regexp.Regexp, code, prefix string) {
	for _, m := range re.FindAllStringSubmatch(code, maxFuncs) {
		t.add(prefix+m[1], m[2])
	}
}

func pyTypes(f *source.File) map[string]string {
	t := types{}
	code := f.Skeleton()
	t.collect(pyBuiltRe, code, "")
	for _, line := range strings.Split(code, "\n") {
		t.collect(pyAnnotatedRe, line, "")
	}
	return t
}

func tsTypes(f *source.File) map[string]string {
	t := types{}
	code := f.Skeleton()
	t.collect(tsBuiltRe, code, "")
	t.collect(tsFieldBuiltRe, code, "this.")
	t.collect(tsFieldTypedRe, code, "this.")
	return t
}

// classBody is a class and the offsets of the braces around its body.
type classBody struct {
	name      string
	open, end int
}

// tsClassBodies returns the classes of f in order of appearance, so that a class written
// inside another comes after it.
func tsClassBodies(f *source.File) []classBody {
	s, skeleton := f.Code(), f.Skeleton()
	var out []classBody
	for _, c := range tsClassRe.FindAllStringSubmatchIndex(skeleton, maxFuncs) {
		open := strings.IndexByte(skeleton[c[1]:], '{')
		if open < 0 {
			continue
		}
		open += c[1]
		if end := source.MatchClose(s, open, source.TypeScript); end >= 0 {
			out = append(out, classBody{s[c[2]:c[3]], open, end})
		}
	}
	return out
}

// tsToolClasses records the class around each tool and handler, so that the this.method()
// calls of one registered inside a class are followed.
func tsToolClasses(f *source.File, classes []classBody) {
	for _, tools := range [][]source.Tool{f.Tools, f.Handlers} {
		for i := range tools {
			for _, c := range classes {
				if tools[i].HasBody() && tools[i].BodyFrom > c.open && tools[i].BodyFrom < c.end {
					tools[i].Class = c.name
				}
			}
		}
	}
}

// tsInstanceMethods adds the methods written directly in a class body. They are only called
// through an object, so their Owner is the class.
func tsInstanceMethods(f *source.File, classes []classBody) {
	skeleton := f.Skeleton()
	for _, c := range classes {
		class, open, end := c.name, c.open, c.end
		body := skeleton[open+1 : end]
		depth, seen := 0, 0
		for _, m := range tsMethodRe.FindAllStringSubmatchIndex(body, maxFuncs) {
			depth += strings.Count(body[seen:m[0]], "{") - strings.Count(body[seen:m[0]], "}")
			seen = m[0]
			name := body[m[2]:m[3]]
			if depth != 0 || name == "constructor" || len(f.Funcs) >= maxFuncs {
				continue // a statement inside another method, not a member
			}
			paren := open + 1 + m[1] - 1
			if params, from, to, ok := tsHandler(f, paren, end); ok {
				n := len(f.Funcs)
				addFunc(f, name, params, from, to, f.LineAt(open+1+m[2]))
				if len(f.Funcs) > n {
					f.Funcs[n].Owner, f.Funcs[n].Class = class, class
				}
			}
		}
	}
}
