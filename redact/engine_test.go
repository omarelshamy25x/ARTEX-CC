package redact

import (
	"bytes"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func mustCompile(t *testing.T, opts Options, rules ...Rule) *Engine {
	t.Helper()
	e, err := Compile(rules, opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var testKey = bytes.Repeat([]byte{7}, 32)

func TestTextMatchersAndActions(t *testing.T) {
	t.Parallel()
	body := []string{"body"}
	cases := []struct {
		name string
		rule Rule
		in   string
		want string
		n    int
	}{
		{"whole value", Rule{ID: "r", In: body}, "abc", "[REDACTED:secret]", 1},
		{"regex", Rule{ID: "r", In: body, Regex: `sk-[a-z0-9]+`, Type: "key"}, "use sk-abc1 and sk-zz9", "use [REDACTED:key] and [REDACTED:key]", 2},
		{"regex group", Rule{ID: "r", In: body, Regex: `token=(\w+)`, Group: 1}, "a token=xyz b", "a token=[REDACTED:secret] b", 1},
		{"regex no match", Rule{ID: "r", In: body, Regex: `nomatch`}, "abc", "abc", 0},
		{"values at boundaries", Rule{ID: "r", In: body, Values: []string{"hunter22"}}, "pw hunter22, xhunter22 hunter22x", "pw [REDACTED:secret], xhunter22 hunter22x", 1},
		{"values with punctuation edges", Rule{ID: "r", In: body, Values: []string{"p@ss!"}}, "ap@ss! a p@ss!b", "ap@ss! a [REDACTED:secret]b", 1},
		{"values longest first", Rule{ID: "r", In: body, Values: []string{"abc", "abc-def"}}, "x abc-def y abc", "x [REDACTED:secret] y [REDACTED:secret]", 2},
		{"values min length", Rule{ID: "r", In: body, Values: []string{"admin", "longpassword"}, MinLength: 8}, "/admin longpassword", "/admin [REDACTED:secret]", 1},
		{"marker placeholders", Rule{ID: "r1", In: body, Type: "jwt", Marker: "<{type}|{rule}|{len}>"}, "abcd", "<jwt|r1|4>", 1},
		{"hash", Rule{ID: "r", In: body, Action: ActionHash}, "abc", "[HMAC:" + Hash(testKey, []byte("abc")) + "]", 1},
		{"length", Rule{ID: "r", In: body, Action: ActionLength}, "abcdef", "[LENGTH:6]", 1},
		{"partial default", Rule{ID: "r", In: body, Action: ActionPartial}, "sk-abcdefghijklmnop", "sk-a****mnop", 1},
		{"partial custom", Rule{ID: "r", In: body, Action: ActionPartial, KeepStart: 2, KeepEnd: 1}, "abcdefgh", "ab****h", 1},
		{"partial short falls back to mask", Rule{ID: "r", In: body, Action: ActionPartial}, "abcdefghij", "[REDACTED:secret]", 1},
		{"drop", Rule{ID: "r", In: body, Action: ActionDrop}, "abc", "", 1},
		{"empty value untouched", Rule{ID: "r", In: body}, "", "", 0},
		{"other location ignored", Rule{ID: "r", In: []string{"header"}}, "abc", "abc", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := mustCompile(t, Options{HashKey: testKey}, tc.rule)
			got, rep := e.Text(tc.in)
			if got != tc.want || rep.Redacted != tc.n || rep.Failed() {
				t.Errorf("Text(%q) = %q, %+v; want %q, %d redacted", tc.in, got, rep, tc.want, tc.n)
			}
		})
	}
}

func TestAllowRules(t *testing.T) {
	t.Parallel()
	body := []string{"body"}
	cases := []struct {
		name  string
		rules []Rule
		in    string
		want  string
	}{
		{
			"allow whole value exempts it",
			[]Rule{{ID: "m", In: body, Regex: `sk-\w+`}, {ID: "a", Allow: true, In: body}},
			"sk-1", "sk-1",
		},
		{
			"allow span exempts only that span",
			[]Rule{{ID: "m", In: body, Regex: `sk-\w+`}, {ID: "a", Allow: true, In: body, Values: []string{"sk-test"}}},
			"sk-test sk-live1", "sk-test [REDACTED:secret]",
		},
		{
			"allow listed after the masking rule still wins",
			[]Rule{{ID: "m", In: body, Action: ActionDrop}, {ID: "a", Allow: true, In: body, Regex: `^public.*`}},
			"public data", "public data",
		},
		{
			"allow covering part of a whole-value span masks the rest",
			[]Rule{{ID: "m", In: body}, {ID: "a", Allow: true, In: body, Regex: `^test`}},
			"testSecretValue", "test[REDACTED:secret]",
		},
		{
			"allow in the middle masks both sides",
			[]Rule{{ID: "m", In: body, Regex: `\S+`}, {ID: "a", Allow: true, In: body, Values: []string{"ok"}}},
			"ab-ok-cd", "[REDACTED:secret]ok[REDACTED:secret]",
		},
		{
			"partly allowed drop still drops",
			[]Rule{{ID: "m", In: body, Action: ActionDrop}, {ID: "a", Allow: true, In: body, Regex: `^test`}},
			"testSecret", "",
		},
		{
			"allow in another location has no effect",
			[]Rule{{ID: "m", In: body}, {ID: "a", Allow: true, In: []string{"header"}}},
			"x", "[REDACTED:secret]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := mustCompile(t, Options{}, tc.rules...)
			if got, _ := e.Text(tc.in); got != tc.want {
				t.Errorf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestOrderEarlierRuleWins(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "first", In: []string{"body"}, Regex: `secret-\w+`, Type: "one"},
		Rule{ID: "second", In: []string{"body"}, Regex: `\w+-value`, Type: "two"},
	)
	got, rep := e.Text("secret-value other-value")
	if want := "[REDACTED:one] [REDACTED:two]"; got != want || rep.Redacted != 2 {
		t.Errorf("got %q %+v, want %q", got, rep, want)
	}
}

var testBuiltins = []Rule{
	{ID: "builtin.test.pw", Set: "builtin.test", In: []string{"body"}, Regex: `pw=(\w+)`, Group: 1, Type: "builtin"},
	{ID: "builtin.artex.test", Set: setArtex, In: []string{"header"}, Keys: []string{"x-artex-test"}},
}

func TestBuiltinsFirstAndReplacedInPlace(t *testing.T) {
	t.Parallel()
	user := Rule{ID: "user", In: []string{"body"}, Regex: `pw=(\w+)`, Group: 1, Type: "user"}
	e, err := compile(testBuiltins, []Rule{user}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Text("pw=abc"); got != "pw=[REDACTED:builtin]" {
		t.Errorf("builtin did not run first: %q", got)
	}

	replaced := Rule{ID: "builtin.test.pw", In: []string{"body"}, Regex: `pw=(\w+)`, Group: 1, Type: "replaced"}
	e, err = compile(testBuiltins, []Rule{user, replaced}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Text("pw=abc"); got != "pw=[REDACTED:replaced]" {
		t.Errorf("replacement did not keep the builtin's position: %q", got)
	}

	off := false
	e, err = compile(testBuiltins, []Rule{{ID: "builtin.test.pw", Enabled: &off}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Text("pw=abc"); got != "pw=abc" {
		t.Errorf("disabled builtin still applied: %q", got)
	}

	if _, err := compile(testBuiltins, []Rule{{ID: "builtin.artex.test", Enabled: &off}}, Options{}); err == nil || !strings.Contains(err.Error(), "cannot be replaced or disabled") {
		t.Errorf("disabling builtin.artex: err = %v", err)
	}

	e, err = compile(testBuiltins, []Rule{user}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := e.Text("pw=abc"); got != "pw=[REDACTED:builtin]" {
		t.Errorf("an earlier compile changed the builtins: %q", got)
	}
}

func TestAllowPartialOverlapOnKeyedField(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "pw", In: []string{"body:json"}, Keys: []string{"password"}},
		Rule{ID: "a", Allow: true, In: []string{"body:json"}, Regex: "^test"},
	)
	got, _ := e.JSON([]byte(`{"password":"testSecretValue"}`))
	if want := `{"password":"test[REDACTED:secret]"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestLaterRuleMasksWhatAnEarlierOneLeft(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "first", In: []string{"body"}, Regex: `abc`, Type: "one"},
		Rule{ID: "second", In: []string{"body"}, Regex: `abcdef`, Type: "two"},
	)
	if got, _ := e.Text("abcdef"); got != "[REDACTED:one][REDACTED:two]" {
		t.Errorf("got %q: part of the later span was shown", got)
	}
}

func TestValueBoundariesAfterEscapes(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{}, Rule{ID: "v", In: []string{"body"}, Values: []string{"Secret123", "Summer2024"}})
	cases := map[string]string{
		`p%3DSecret123`:        `p%3D[REDACTED:secret]`,
		`a%20Secret123%20b`:    `a%20[REDACTED:secret]%20b`,
		`%22Summer2024%22`:     `%22[REDACTED:secret]%22`,
		`line\nSummer2024`:     `line\n[REDACTED:secret]`,
		`q\u0022Summer2024`:    `q\u0022[REDACTED:secret]`,
		`x_Summer2024`:         `x_Summer2024`,
		`1Secret123`:           `1Secret123`,
		`Secret1234`:           `Secret1234`,
		`a\\nSummer2024`:       `a\\nSummer2024`,
		`a\\\nSummer2024`:      `a\\\n[REDACTED:secret]`,
		`a\\\\nSummer2024`:     `a\\\\nSummer2024`,
		`b\x41Summer2024`:      `b\x41[REDACTED:secret]`,
		`b\\x41Summer2024`:     `b\\x41Summer2024`,
		`b\\\u0041Summer2024`:  `b\\\u0041[REDACTED:secret]`,
		`Secret123/Summer2024`: `[REDACTED:secret]/[REDACTED:secret]`,
	}
	for in, want := range cases {
		if got, _ := e.Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDistinctive(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		"admin":            false,
		"changeme":         false,
		"admin123":         false,
		"password":         false,
		"Summer2024":       true,
		"Tr0ub4dor&3":      true,
		"Ab1":              false,
		"correcthorsebatt": true,
		"pass-word9":       true,
	}
	for in, want := range cases {
		if got := Distinctive(in); got != want {
			t.Errorf("Distinctive(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestBuiltinArtexAlwaysOn(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{})
	h := http.Header{
		"X-Artex-Identity":    {"tok"},
		"Proxy-Authorization": {"Basic abc"},
		"Cookie":              {"a=1; artex-session=s3cret"},
		"Accept":              {"*/*"},
	}
	e.Header(h)
	want := http.Header{
		"X-Artex-Identity":    {"[REDACTED:artex]"},
		"Proxy-Authorization": {"[REDACTED:artex]"},
		"Cookie":              {"a=1; artex-session=[REDACTED:artex]"},
		"Accept":              {"*/*"},
	}
	if !reflect.DeepEqual(h, want) {
		t.Errorf("got %v, want %v", h, want)
	}
}

func TestHeaderNonCanonicalCookie(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{})
	h := map[string][]string{"cookie": {"artex-session=s3cret"}, "set-cookie": {"artex-session=s3cret; Path=/"}}
	e.Header(h)
	want := map[string][]string{"cookie": {"artex-session=[REDACTED:artex]"}, "set-cookie": {"artex-session=[REDACTED:artex]; Path=/"}}
	if !reflect.DeepEqual(h, want) {
		t.Errorf("non-canonical cookie headers not parsed: %v", h)
	}
}

func TestHeader(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "auth", In: []string{"header"}, Keys: []string{"authorization"}, Regex: `^\S+\s+(.+)$`, Group: 1, Type: "auth"},
		Rule{ID: "drop", In: []string{"header"}, Keys: []string{"x-debug-*"}, Action: ActionDrop},
		Rule{ID: "ckdrop", In: []string{"cookie"}, Keys: []string{"tracker"}, Action: ActionDrop},
		Rule{ID: "ck", In: []string{"cookie"}, Keys: []string{"*"}, ExceptKeys: []string{"lang"}, Type: "cookie"},
	)
	h := http.Header{
		"Authorization": {"Bearer abc.def"},
		"X-Debug-Token": {"1", "2"},
		"Cookie":        {"lang=en; sid=xyz"},
		"Set-Cookie":    {"sid=abc; Path=/; HttpOnly", "lang=en", "tracker=1; Path=/"},
	}
	rep := e.Header(h)
	want := http.Header{
		"Authorization": {"Bearer [REDACTED:auth]"},
		"Cookie":        {"lang=en; sid=[REDACTED:cookie]"},
		"Set-Cookie":    {"sid=[REDACTED:cookie]; Path=/; HttpOnly", "lang=en"},
	}
	if !reflect.DeepEqual(h, want) {
		t.Errorf("got %v, want %v", h, want)
	}
	if rep.Redacted != 6 {
		t.Errorf("redacted %d, want 6", rep.Redacted)
	}
}

func TestQueryAndForm(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "q", In: []string{"query", "body:form"}, Keys: []string{"*token*", "sig"}, Type: "q"},
		Rule{ID: "d", In: []string{"body:form"}, Keys: []string{"password"}, Action: ActionDrop},
	)
	got, rep := e.URL("https://h.example/p?b=1&access_token=a%20b&sig=x&c=%zz")
	if want := "https://h.example/p?b=1&access_token=%5BREDACTED%3Aq%5D&sig=%5BREDACTED%3Aq%5D&c=%zz"; got != want || rep.Redacted != 2 {
		t.Errorf("URL = %q %+v, want %q", got, rep, want)
	}
	form, rep := e.Form([]byte("user=bob&password=hunter2&csrf_token=t&x"))
	if want := "user=bob&csrf_token=%5BREDACTED%3Aq%5D&x"; string(form) != want || rep.Redacted != 2 {
		t.Errorf("Form = %q %+v, want %q", form, rep, want)
	}
	in := []byte("a=1&b=2")
	if out, rep := e.Form(in); string(out) != string(in) || rep.Redacted != 0 {
		t.Errorf("unchanged form rewritten: %q", out)
	}
}

func TestFormUndecodableValueFailsClosed(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{}, Rule{ID: "pw", In: []string{"body:form"}, Keys: []string{"password"}})
	out, rep := e.Form([]byte("user=%zz&password=%zz"))
	if want := "user=%zz&password=%5Bredaction-skipped%5D"; string(out) != want || !rep.Failed() {
		t.Errorf("got %q %+v, want %q failed", out, rep, want)
	}
}

func TestURLParts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		rule Rule
		in   string
		want string
	}{
		{"userinfo password", Rule{ID: "r", In: []string{"url.userinfo"}, Keys: []string{"password"}, Type: "pw"}, "https://bob:pw@h.example/", "https://bob:%5BREDACTED%3Apw%5D@h.example/"},
		{"userinfo drop password", Rule{ID: "r", In: []string{"url.userinfo"}, Keys: []string{"password"}, Action: ActionDrop}, "https://bob:pw@h.example/", "https://bob@h.example/"},
		{"userinfo drop all", Rule{ID: "r", In: []string{"url.userinfo"}, Action: ActionDrop}, "https://bob:pw@h.example/x", "https://h.example/x"},
		{"path", Rule{ID: "r", In: []string{"url.path"}, Regex: `/users/(\d+)`, Group: 1, Marker: "ID"}, "https://h.example/users/42/x?q=1", "https://h.example/users/ID/x?q=1"},
		{"whole url", Rule{ID: "r", In: []string{"url"}, Regex: `h\.example`, Marker: "host"}, "https://h.example/a", "https://host/a"},
		{"no change keeps raw", Rule{ID: "r", In: []string{"url.path"}, Regex: `nomatch`}, "https://h.example/a%2Fb?x=%41", "https://h.example/a%2Fb?x=%41"},
		{"unparsable fails closed", Rule{ID: "r", In: []string{"query"}}, "http://h.example/%zz", SkippedMarker},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := mustCompile(t, Options{}, tc.rule)
			if got, _ := e.URL(tc.in); got != tc.want {
				t.Errorf("URL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestValueBoundariesInCJKText(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{}, Rule{ID: "v", In: []string{"body"}, Values: []string{"SecretPassw0rd!", "Secret123"}})
	cases := map[string]string{
		`密码是SecretPassw0rd!。`:     `密码是[REDACTED:secret]。`,
		`パスワードはSecret123です`:       `パスワードは[REDACTED:secret]です`,
		`비밀번호는Secret123입니다`:       `비밀번호는[REDACTED:secret]입니다`,
		`x密码Secret123x`:           `x密码Secret123x`,
		`éSecret123`:              `éSecret123`,
		`Secret123中文Secret123abc`: `[REDACTED:secret]中文Secret123abc`,
		`ユーザーSecret123!`:          `ユーザー[REDACTED:secret]!`,
		`サーバーSecretPassw0rd!です`:   `サーバー[REDACTED:secret]です`,
		`ｻｰﾊﾞｰSecret123!`:         `ｻｰﾊﾞｰ[REDACTED:secret]!`,
		`ﾊﾟｽﾜｰﾄﾞSecret123`:        `ﾊﾟｽﾜｰﾄﾞ[REDACTED:secret]`,
		`ｶﾞﾊﾟSecret123`:           `ｶﾞﾊﾟ[REDACTED:secret]`,
		`締〆Secret123`:             `締〆[REDACTED:secret]`,
		`第１Secret123`:             `第１Secret123`,
		`Secret123１`:              `Secret123１`,
	}
	for in, want := range cases {
		if got, _ := e.Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJSON(t *testing.T) {
	t.Parallel()
	j := []string{"body:json"}
	cases := []struct {
		name string
		rule Rule
		in   string
		want string
	}{
		{"key any depth", Rule{ID: "r", In: j, Keys: []string{"password"}}, `{"a":{"Password":"x","n":1},"password":2}`, `{"a":{"Password":"[REDACTED:secret]","n":1},"password":"[REDACTED:secret]"}`},
		{"except keys", Rule{ID: "r", In: j, Keys: []string{"*token*"}, ExceptKeys: []string{"token_type"}}, `{"access_token":"a","token_type":"bearer"}`, `{"access_token":"[REDACTED:secret]","token_type":"bearer"}`},
		{"array elements take the array key", Rule{ID: "r", In: j, Keys: []string{"codes"}, Regex: `\d+`}, `{"codes":["a1","b22"]}`, `{"codes":["a[REDACTED:secret]","b[REDACTED:secret]"]}`},
		{"key matches a container", Rule{ID: "r", In: j, Keys: []string{"secret"}, Action: ActionLength}, `{"secret":{"a":[1,2]},"b":1}`, `{"secret":"[LENGTH:11]","b":1}`},
		{"json path wildcard", Rule{ID: "r", In: j, JSONPaths: []string{"users[*].pw"}}, `{"users":[{"pw":"a"},{"pw":"b"}],"pw":"c"}`, `{"users":[{"pw":"[REDACTED:secret]"},{"pw":"[REDACTED:secret]"}],"pw":"c"}`},
		{"json path index", Rule{ID: "r", In: j, JSONPaths: []string{"$.users[1].pw"}}, `{"users":[{"pw":"a"},{"pw":"b"}]}`, `{"users":[{"pw":"a"},{"pw":"[REDACTED:secret]"}]}`},
		{"json path quoted key", Rule{ID: "r", In: j, JSONPaths: []string{"['a.b']"}}, `{"a.b":"x","a":{"b":"y"}}`, `{"a.b":"[REDACTED:secret]","a":{"b":"y"}}`},
		{"json path root array", Rule{ID: "r", In: j, JSONPaths: []string{"[0]"}}, `["x","y"]`, `["[REDACTED:secret]","y"]`},
		{"drop member", Rule{ID: "r", In: j, Keys: []string{"pw"}, Action: ActionDrop}, `{"a":1,"pw":"x","b":[{"pw":1}]}`, `{"a":1,"b":[{}]}`},
		{"drop array element", Rule{ID: "r", In: j, Values: []string{"bad"}, Action: ActionDrop}, `["ok","bad",3]`, `["ok",3]`},
		{"values in strings", Rule{ID: "r", In: j, Values: []string{"s3cretvalue"}}, `{"log":"login s3cretvalue ok","n":"s3cretvalue"}`, `{"log":"login [REDACTED:secret] ok","n":"[REDACTED:secret]"}`},
		{"order and duplicates kept", Rule{ID: "r", In: j, Keys: []string{"k"}}, `{"z":1,"k":"a","a":2,"k":"b"}`, `{"z":1,"k":"[REDACTED:secret]","a":2,"k":"[REDACTED:secret]"}`},
		{"unchanged body as given", Rule{ID: "r", In: j, Keys: []string{"nope"}}, "{ \"a\" : 1.50 }", "{ \"a\" : 1.50 }"},
		{"escapes kept verbatim", Rule{ID: "r", In: j, Keys: []string{"k"}}, `{"a\u0041":"x\u0026y\/","k":"s"}`, `{"a\u0041":"x\u0026y\/","k":"[REDACTED:secret]"}`},
		{"numbers kept verbatim", Rule{ID: "r", In: j, Keys: []string{"k"}}, `{"big":12345678901234567890,"f":1.50,"k":"x","t":true,"n":null}`, `{"big":12345678901234567890,"f":1.50,"k":"[REDACTED:secret]","t":true,"n":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := mustCompile(t, Options{}, tc.rule)
			got, rep := e.JSON([]byte(tc.in))
			if string(got) != tc.want || rep.Failed() {
				t.Errorf("JSON(%s) = %s %+v, want %s", tc.in, got, rep, tc.want)
			}
		})
	}
}

func TestJSONObjectKeys(t *testing.T) {
	t.Parallel()
	j := []string{"body:json"}
	cases := []struct {
		name  string
		rules []Rule
		in    string
		want  string
	}{
		{"values match keys", []Rule{{ID: "r", In: j, Values: []string{"SecretPassw0rd!"}}}, `{"SecretPassw0rd!":1,"a":{"x SecretPassw0rd!":"SecretPassw0rd!"}}`, `{"[REDACTED:secret]":1,"a":{"x [REDACTED:secret]":"[REDACTED:secret]"}}`},
		{"regex matches keys", []Rule{{ID: "r", In: j, Regex: `sk-[a-z0-9]+`}}, `{"sk-abc1":"v"}`, `{"[REDACTED:secret]":"v"}`},
		{"keyed rule leaves keys", []Rule{{ID: "r", In: j, Keys: []string{"*token*"}, Regex: `.+`}}, `{"access_token":"abc"}`, `{"access_token":"[REDACTED:secret]"}`},
		{"path rule leaves keys", []Rule{{ID: "r", In: j, JSONPaths: []string{"a"}, Regex: `.+`}}, `{"a":{"b":1}}`, `{"a":{"b":1}}`},
		{"body rule leaves keys", []Rule{{ID: "t", In: []string{"body"}, Values: []string{"SecretPassw0rd!"}}, {ID: "k", In: j, Keys: []string{"pw"}}}, `{"SecretPassw0rd!":1,"pw":"x"}`, `{"SecretPassw0rd!":1,"pw":"[REDACTED:secret]"}`},
		{"except_keys rule leaves keys", []Rule{{ID: "r", In: j, ExceptKeys: []string{"id"}, Regex: `.+`}}, `{"id":"1","name":"x"}`, `{"id":"1","name":"[REDACTED:secret]"}`},
		{"whole value rule leaves keys", []Rule{{ID: "r", In: j, Keys: []string{"*"}}}, `{"k":"v"}`, `{"k":"[REDACTED:secret]"}`},
		{"keyed rules still see the original key", []Rule{{ID: "r", In: j, Values: []string{"pw-SecretPassw0rd"}}, {ID: "k", In: j, Keys: []string{"pw-*"}, Type: "k"}}, `{"pw-SecretPassw0rd":"v"}`, `{"[REDACTED:secret]":"[REDACTED:k]"}`},
		{"drop removes the member", []Rule{{ID: "r", In: j, Values: []string{"bad-key-1"}, Action: ActionDrop}}, `{"a":1,"bad-key-1":2}`, `{"a":1}`},
		{"allow exempts keys", []Rule{{ID: "r", In: j, Values: []string{"SecretPassw0rd!"}}, {ID: "a", Allow: true, In: j, Values: []string{"SecretPassw0rd!"}}}, `{"SecretPassw0rd!":1}`, `{"SecretPassw0rd!":1}`},
		{"escaped key re-encoded", []Rule{{ID: "r", In: j, Values: []string{"Secret123"}}}, `{"a\u0026 Secret123":1,"b\u0026":2}`, `{"a\u0026 [REDACTED:secret]":1,"b\u0026":2}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := mustCompile(t, Options{}, tc.rules...)
			got, rep := e.JSON([]byte(tc.in))
			if string(got) != tc.want || rep.Failed() {
				t.Errorf("JSON(%s) = %s %+v, want %s", tc.in, got, rep, tc.want)
			}
		})
	}
}

func TestJSONAllowContainer(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "m", In: []string{"body:json"}, Keys: []string{"*"}},
		Rule{ID: "a", Allow: true, In: []string{"body:json"}, JSONPaths: []string{"public"}},
	)
	got, _ := e.JSON([]byte(`{"public":{"x":"1"},"private":{"y":"2"}}`))
	if want := `{"public":{"x":"1"},"private":"[REDACTED:secret]"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestJSONWholeContainerIgnoresValueRules(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{},
		Rule{ID: "v", In: []string{"body:json"}, Values: []string{"inner"}, Type: "v"},
		Rule{ID: "k", In: []string{"body:json"}, Keys: []string{"secret"}, Type: "k"},
	)
	got, _ := e.JSON([]byte(`{"secret":{"a":"inner"},"b":"inner"}`))
	if want := `{"secret":"[REDACTED:k]","b":"[REDACTED:v]"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

func TestFailClosed(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{MaxBodySize: 16},
		Rule{ID: "j", In: []string{"body:json"}, Keys: []string{"pw"}},
		Rule{ID: "b", In: []string{"body", "header", "body:form"}, Keys: nil, Regex: "x"},
	)
	if out, rep := e.JSON([]byte(`{"pw":"x","pad":"aaaaaaaaaaaa"}`)); string(out) != SkippedMarker || !rep.Failed() {
		t.Errorf("oversize JSON: %s %+v", out, rep)
	}
	if out, rep := e.JSON([]byte(`{"pw":`)); string(out) != SkippedMarker || !rep.Failed() {
		t.Errorf("invalid JSON: %s %+v", out, rep)
	}
	if out, rep := e.JSON([]byte(`{"pw":"x"} {}`)); string(out) != SkippedMarker || !rep.Failed() {
		t.Errorf("trailing JSON: %s %+v", out, rep)
	}
	if out, rep := e.JSON([]byte(`{"a":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`)); !rep.Failed() || string(out) != SkippedMarker {
		t.Errorf("oversize JSON without a match must still fail closed: %s %+v", out, rep)
	}
	if out, rep := e.Text(strings.Repeat("a", 17)); out != SkippedMarker || !rep.Failed() {
		t.Errorf("oversize text: %q %+v", out, rep)
	}
	if out, rep := e.Form([]byte(strings.Repeat("a", 17))); string(out) != SkippedMarker || !rep.Failed() {
		t.Errorf("oversize form: %q %+v", out, rep)
	}
	h := http.Header{"A": {strings.Repeat("a", 17), "short x"}}
	if rep := e.Header(h); !reflect.DeepEqual(h["A"], []string{SkippedMarker, "short [REDACTED:secret]"}) || rep.Skipped != 1 || rep.Redacted != 1 {
		t.Errorf("oversize header value: %v %+v", h, rep)
	}
}

func TestNoRulesForLocationLeavesInputAlone(t *testing.T) {
	t.Parallel()
	e := mustCompile(t, Options{MaxBodySize: 4})
	in := []byte("not json at all, and long")
	if out, rep := e.JSON(in); string(out) != string(in) || rep.Failed() {
		t.Errorf("JSON without body:json rules changed input: %s %+v", out, rep)
	}
	if out, rep := e.Text(string(in)); out != string(in) || rep.Failed() {
		t.Errorf("Text without body rules changed input: %s %+v", out, rep)
	}
}
