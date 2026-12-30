package source

import "testing"

func TestMaskProseBlanksSentencesOnly(t *testing.T) {
	for in, want := range map[string]string{
		`raise ValueError("not in the allowlist")`: `raise ValueError("                    ")`,
		`if scheme in ("https", "http"):`:          `if scheme in ("https", "http"):`,
		`x = os.environ["ALLOWED_DIRS"]`:           `x = os.environ["ALLOWED_DIRS"]`,
		`f"{safe_url(u)} is the link"`:             `f"{safe_url(u)} is the link"`,
		`check(u)  # not in the allowlist`:         `check(u)  # not in the allowlist`,
	} {
		if got := MaskProse(in, Python); got != want {
			t.Errorf("MaskProse(%q) = %q, want %q", in, got, want)
		}
	}
}
