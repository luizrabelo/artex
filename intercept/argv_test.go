package intercept

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func hasInv(t *testing.T, src, want string) {
	t.Helper()
	invs, _ := AnalyzeCommand(src)
	wantToks := strings.Fields(want)
	for _, inv := range invs {
		if len(inv.Argv) < len(wantToks) {
			continue
		}
		ok := true
		for i, w := range wantToks {
			if inv.Argv[i] != w {
				ok = false
				break
			}
		}
		if ok {
			return
		}
	}
	t.Errorf("AnalyzeCommand(%q): no invocation %q in %v", src, want, invs)
}

func TestAnalyzeCommandInvocations(t *testing.T) {
	hasInv(t, "rm -rf /", "rm -rf /")
	hasInv(t, "echo x | xargs -I{} rm -rf {}", "rm -rf {}")
	hasInv(t, "sudo -u root rm -rf /", "rm -rf /")
	hasInv(t, "timeout -k 5 10 rm -rf /", "rm -rf /")
	hasInv(t, "env FOO=1 rm -rf /", "rm -rf /")
	hasInv(t, "bash -c 'rm -rf /'", "rm -rf /")
	hasInv(t, "sh -c \"cd /tmp && rm -rf .\"", "rm -rf .")
	hasInv(t, "alias wipe='rm -rf'; wipe /data", "rm -rf /data")
	hasInv(t, "f() { rm -rf /; }; f", "rm -rf /")
	hasInv(t, "echo $(rm -rf /)", "rm -rf /")
	hasInv(t, "if true; then rm -rf /; fi", "rm -rf /")
	hasInv(t, "for x in a b; do rm -rf $x; done", "rm -rf")
	hasInv(t, "trap 'rm -rf /' EXIT", "rm -rf /")
	hasInv(t, "nice -n 5 rm -rf /", "rm -rf /")
	hasInv(t, "/bin/rm -rf /", "/bin/rm -rf /")
	hasInv(t, "FOO=1 rm -rf /", "rm -rf /") // leading assignment is not argv[0]
}

func TestAnalyzeCommandPossible(t *testing.T) {
	for _, src := range []string{
		"eval $X",
		"eval \"rm -rf /\"",
		"source ~/.bashrc",
		". ./env.sh",
		"trap 'echo bye' EXIT",
		"$CMD --force",
		"${P} -rf /",
		"rm -rf 'unterminated",
	} {
		_, possible := AnalyzeCommand(src)
		if !possible {
			t.Errorf("AnalyzeCommand(%q): possible=false, want true", src)
		}
	}
	// Plain commands are not possible.
	for _, src := range []string{"rm -rf /", "echo $(date)", "ls -la | grep x"} {
		if _, possible := AnalyzeCommand(src); possible {
			t.Errorf("AnalyzeCommand(%q): possible=true, want false", src)
		}
	}
}

func TestArgvTokensMatch(t *testing.T) {
	cases := []struct {
		pattern, argv string
		want          bool
	}{
		{"rm -*r* -*f*", "rm -rf /", true},
		{"rm -*r* -*f*", "rm -fr /tmp", true},
		{"rm -*r* -*f*", "rm -r /tmp", false},
		{"rm -*r* -*f*", "rmdir -rf /", false},
		{"rm -*r* -*f*", "/bin/rm -rf /", true}, // basename match on program
		{"/bin/rm -*", "/usr/bin/rm -rf /", false},
		{"curl *-X DELETE*", "curl -s -X DELETE http://t/", true},
		{"curl *-X DELETE*", "curl -X GET http://t/", false},
		{"* **", "anything at all", true},
		{"rm -rf", "rm", false},  // pattern needs both tokens present
		{"rm", "rm -rf /", true}, // prefix semantics
	}
	for _, c := range cases {
		toks := CompileArgvPattern(c.pattern)
		if toks == nil {
			t.Fatalf("pattern %q did not compile", c.pattern)
		}
		if got := argvTokensMatch(toks, strings.Fields(c.argv)); got != c.want {
			t.Errorf("match(%q, %q) = %v, want %v", c.pattern, c.argv, got, c.want)
		}
	}
	if CompileArgvPattern("") != nil || CompileArgvPattern("[bad") != nil {
		t.Error("invalid patterns must not compile")
	}
}

func argvRule(name, pattern, action string) compiledRule {
	r := compiledRule{argvTokens: CompileArgvPattern(pattern)}
	r.Name = name
	r.MatchType = "argv"
	r.MatchTarget = "tool_input"
	r.Pattern = pattern
	r.Action = action
	r.ID = 42
	return r
}

func TestMatchRulesArgv(t *testing.T) {
	rules := []compiledRule{argvRule("rm-argv", "rm -*r* -*f*", "deny")}
	input := []byte(`{"command":"sudo rm -rf /"}`)
	dec, ok := matchRules(rules, "Bash", input)
	if !ok || dec.Action != "deny" || dec.RuleName != "rm-argv" {
		t.Fatalf("sudo rm: dec=%+v ok=%v, want deny via rm-argv", dec, ok)
	}

	// Unrelated command: no match.
	if _, ok := matchRules(rules, "Bash", []byte(`{"command":"ls -la"}`)); ok {
		t.Fatal("ls matched an rm argv rule")
	}

	// Possible-match escalation: ambiguous constructs ask when an argv
	// rule exists...
	dec, ok = matchRules(rules, "Bash", []byte(`{"command":"eval $X"}`))
	if !ok || dec.Action != "ask" {
		t.Fatalf("eval: dec=%+v ok=%v, want ask escalation", dec, ok)
	}
	// ...but with no argv rules there is no escalation.
	regexRule := compiledRule{}
	regexRule.MatchType = "regex"
	regexRule.MatchTarget = "tool_input"
	if _, ok := matchRules([]compiledRule{regexRule}, "Bash", []byte(`{"command":"eval $X"}`)); ok {
		t.Fatal("eval escalated without any argv rule in force")
	}

	// A higher-priority allow regex wins over the argv deny (first match).
	allow := compiledRule{}
	allow.Name = "allow-rm"
	allow.MatchType = "regex"
	allow.MatchTarget = "tool_input"
	allow.Pattern = "rm -rf /tmp/safe"
	allow.Action = "allow"
	allow.re = regexp.MustCompile(allow.Pattern)
	dec, ok = matchRules([]compiledRule{allow, rules[0]}, "Bash", []byte(`{"command":"rm -rf /tmp/safe"}`))
	if !ok || dec.Action != "allow" {
		t.Fatalf("priority: dec=%+v ok=%v, want allow", dec, ok)
	}

	// Non-shell tools never trigger argv matching/escalation.
	if _, ok := matchRules(rules, "Read", []byte(`{"file_path":"/etc/passwd"}`)); ok {
		t.Fatal("Read matched a shell argv rule")
	}

	var _ = db.InterceptRule{}
}
