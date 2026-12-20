package hostname

import "testing"

func TestKnownSuffix(t *testing.T) {
	for _, c := range []struct {
		h    string
		want bool
	}{
		{"example.com", true},
		{"evil.co.uk", true},
		{"dc01.corp.htb", true},
		{"box.thm", true},
		{"exploit.py", true},
		{"notes.txt", false},
		{"ysoserial.jar", false},
		{"settings.ini", false},
	} {
		if got := KnownSuffix(c.h); got != c.want {
			t.Errorf("KnownSuffix(%q) = %v, want %v", c.h, got, c.want)
		}
	}
}

func TestFileExt(t *testing.T) {
	for _, c := range []struct {
		w    string
		want bool
	}{
		{"exploit.py", true},
		{"RUN.SH", true},
		{"loot.zip", true},
		{"/tmp/notes.md", true},
		{"evil.com", false},
		{"in.htb", false},
		{"Makefile", false},
	} {
		if got := FileExt(c.w); got != c.want {
			t.Errorf("FileExt(%q) = %v, want %v", c.w, got, c.want)
		}
	}
}
