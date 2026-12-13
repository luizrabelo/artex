package intercept

// Shell argv analysis for match_type="argv" intercept rules.
//
// Regex rules see the raw command string, so `sudo rm -rf /`,
// `bash -c 'rm -rf /'`, `echo x | xargs rm -rf` or an alias/function
// indirection can slip a destructive invocation past a pattern written
// for the plain spelling. This analyzer parses the command with a real
// POSIX-shell parser (mvdan/sh) and reconstructs every invocation's argv:
//
//   - pipelines, &&/||/;, if/for/while/case bodies, subshells and blocks
//     are all traversed; command/process substitutions are recursed into;
//   - wrapper programs (sudo, env, nice, timeout, stdbuf, busybox, xargs)
//     are unwrapped so the real program is visible (the wrapper invocation
//     is recorded too, so rules can target either);
//   - `bash -c <script>` (and friends) payloads are parsed recursively;
//   - shell functions and aliases defined in the same command are expanded
//     at their call sites (depth-capped);
//   - trap actions are parsed recursively.
//
// Constructs whose effect cannot be known statically — eval, source/.,
// a dynamically-computed program name, unparsable input — set Possible:
// Match() escalates those to approval when argv rules are in force
// (fail-closed: ambiguity is never silently allowed past an argv policy).
// Dynamic argument VALUES (variables, substitutions) keep token positions
// with a placeholder, so token-count and glob matching still work.

import (
	"encoding/json"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// dynPlaceholder stands for a word whose value depends on runtime state
// (parameter expansion, substitution, arithmetic). It is a single token,
// so glob patterns like "*" match it and arity checks stay meaningful.
const dynPlaceholder = "\x01"

// Invocation is one reconstructed command invocation.
type Invocation struct {
	Argv    []string
	Dynamic bool // program name is dynamic (cannot be known statically)
}

// shellToolsArgv lists tools whose input carries a shell command string
// this analyzer understands.
var shellToolsArgv = map[string][]string{
	"Bash":       {"command"},
	"shell_open": {"command"},
}

// commandFromInput extracts the shell command from a tool call's JSON
// input for argv-capable tools. ok=false when the tool carries no
// analyzable command.
func commandFromInput(toolName string, input []byte) (string, bool) {
	fields, ok := shellToolsArgv[toolName]
	if !ok || len(fields) == 0 {
		return "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(input, &obj); err != nil {
		return "", false
	}
	raw, ok := obj[fields[0]]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// --- pattern matching ---------------------------------------------------------

// CompileArgvPattern validates and tokenizes an argv rule pattern
// (space-separated token globs). Returns nil for an invalid pattern.
func CompileArgvPattern(pattern string) []string {
	toks := strings.Fields(pattern)
	if len(toks) == 0 || len(toks) > 64 {
		return nil
	}
	for _, t := range toks {
		if _, err := path.Match(t, ""); err != nil {
			return nil
		}
	}
	return toks
}

// argvTokensMatch reports whether the pattern matches the invocation:
// the program token must match argv[0] (or its basename when the pattern
// has no slash); the remaining pattern tokens must match argv tokens in
// order (subsequence — intervening arguments are allowed, and one argv
// token may satisfy several consecutive pattern tokens, which is how a
// bundled flag token like "-rf" satisfies both "-*r*" and "-*f*").
func argvTokensMatch(tokens []string, argv []string) bool {
	if len(tokens) == 0 || len(argv) == 0 {
		return false
	}
	prog := tokens[0]
	if ok, _ := path.Match(prog, argv[0]); !ok {
		if strings.Contains(prog, "/") {
			return false
		}
		if ok, _ := path.Match(prog, path.Base(argv[0])); !ok {
			return false
		}
	}
	searchFrom := 1
	for _, pat := range tokens[1:] {
		if pat == "**" {
			pat = "*"
		}
		found := -1
		for i := searchFrom; i < len(argv); i++ {
			if ok, _ := path.Match(pat, argv[i]); ok {
				found = i
				break
			}
		}
		if found < 0 {
			return false
		}
		searchFrom = found // allow the next pattern token to reuse this argv token
	}
	return true
}

// argvPatternMatches reports whether any invocation matches the pattern.
func argvPatternMatches(tokens []string, invs []Invocation) bool {
	for _, inv := range invs {
		if argvTokensMatch(tokens, inv.Argv) {
			return true
		}
	}
	return false
}

// --- analysis -----------------------------------------------------------------

type argvCollector struct {
	funcs     map[string]*syntax.Stmt
	aliases   map[string][]string
	invs      []Invocation
	possible  bool
	expanding map[string]int
}

// AnalyzeCommand parses a shell command string and returns every
// invocation's argv plus whether execution contains statically-undecidable
// constructs (Possible — see package comment). Unparsable input is
// Possible with no invocations.
func AnalyzeCommand(src string) ([]Invocation, bool) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	f, err := parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return nil, true
	}
	c := &argvCollector{
		funcs:     map[string]*syntax.Stmt{},
		aliases:   map[string][]string{},
		expanding: map[string]int{},
	}
	c.collectDefs(f)
	c.walkStmts(f.Stmts)
	return c.invs, c.possible
}

// collectDefs gathers function definitions and alias definitions anywhere
// in the tree (order-insensitive over-approximation is fine for a gate).
func (c *argvCollector) collectDefs(f *syntax.File) {
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.FuncDecl:
			if x.Name != nil {
				c.funcs[x.Name.Value] = x.Body
			}
		case *syntax.CallExpr:
			if len(x.Args) >= 2 {
				if p0, dyn := evalWord(x.Args[0]); !dyn && p0 == "alias" {
					for _, w := range x.Args[1:] {
						tok, dyn := evalWord(w)
						if dyn {
							continue
						}
						name, val, ok := strings.Cut(tok, "=")
						if !ok || name == "" {
							continue
						}
						// Tokenize the alias body statically (best effort).
						sub, subPossible := AnalyzeCommand(val)
						_ = subPossible
						if len(sub) == 1 && !sub[0].Dynamic {
							c.aliases[name] = sub[0].Argv
						} else if fields := strings.Fields(val); len(fields) > 0 {
							c.aliases[name] = fields
						}
					}
				}
			}
		}
		return true
	})
}

func (c *argvCollector) walkStmts(stmts []*syntax.Stmt) {
	for _, s := range stmts {
		c.walkStmt(s)
	}
}

func (c *argvCollector) walkStmt(s *syntax.Stmt) {
	if s == nil {
		return
	}
	switch cmd := s.Cmd.(type) {
	case *syntax.CallExpr:
		c.handleCall(cmd)
	case *syntax.BinaryCmd:
		c.walkStmt(cmd.X)
		c.walkStmt(cmd.Y)
	case *syntax.Block:
		c.walkStmts(cmd.Stmts)
	case *syntax.Subshell:
		c.walkStmts(cmd.Stmts)
	case *syntax.IfClause:
		c.walkStmts(cmd.Cond)
		c.walkStmts(cmd.Then)
		if cmd.Else != nil {
			c.walkStmt(&syntax.Stmt{Cmd: cmd.Else})
		}
	case *syntax.WhileClause:
		c.walkStmts(cmd.Cond)
		c.walkStmts(cmd.Do)
	case *syntax.ForClause:
		c.walkStmts(cmd.Do)
	case *syntax.CaseClause:
		c.walkWordCmds(cmd.Word)
		for _, item := range cmd.Items {
			for _, p := range item.Patterns {
				c.walkWordCmds(p)
			}
			c.walkStmts(item.Stmts)
		}
	case *syntax.FuncDecl:
		// Body analyzed at call sites; also analyze it once so uncalled
		// bodies are at least seen (a definition alone executes nothing,
		// but over-approximation here is the safe direction for a gate —
		// bodies are walked by handleCall expansion with the same rules).
		c.walkStmt(cmd.Body)
	default:
		// TestClause, DeclClause, ArithmCmd, TimeClause, ...: recurse into
		// any nested substitutions.
		c.walkSubstitutions(s)
	}
}

// walkSubstitutions recurses into every command/process substitution found
// under node n.
func (c *argvCollector) walkSubstitutions(n syntax.Node) {
	if n == nil {
		return
	}
	syntax.Walk(n, func(x syntax.Node) bool {
		switch t := x.(type) {
		case *syntax.CmdSubst:
			c.walkStmts(t.Stmts)
			return false
		case *syntax.ProcSubst:
			c.walkStmts(t.Stmts)
			return false
		}
		return true
	})
}

func (c *argvCollector) walkWordCmds(w *syntax.Word) {
	if w != nil {
		c.walkSubstitutions(w)
	}
}

// handleCall processes one CallExpr: substitutions in assigns/args, alias
// and function expansion, wrapper unwrapping, interpreter recursion, and
// the possible-match constructs.
func (c *argvCollector) handleCall(ce *syntax.CallExpr) {
	for _, a := range ce.Assigns {
		if a.Value != nil {
			c.walkWordCmds(a.Value)
		}
	}
	c.walkSubstitutions(ce)

	argv := make([]string, 0, len(ce.Args))
	dynamic := false
	for _, w := range ce.Args {
		tok, dyn := evalWord(w)
		argv = append(argv, tok)
		if dyn {
			dynamic = true
		}
	}
	if len(argv) == 0 {
		return
	}
	c.record(argv, dynamic, 0)
}

// record applies expansions/unwrapping for one argv and appends the
// resulting invocation(s). depth bounds alias/function expansion.
func (c *argvCollector) record(argv []string, dynamic bool, depth int) {
	if len(argv) == 0 {
		return
	}
	prog := argv[0]
	base := path.Base(prog)

	// Alias expansion (one level per depth step).
	if !dynamic && depth < 3 {
		if aliasArgv, ok := c.aliases[prog]; ok {
			expanded := append(append([]string{}, aliasArgv...), argv[1:]...)
			c.record(expanded, dynamic, depth+1)
			return
		}
	}

	c.invs = append(c.invs, Invocation{Argv: argv, Dynamic: isDynToken(prog)})
	if dynamic && isDynToken(prog) {
		c.possible = true
	}

	// Shell function call: analyze the body at the call site.
	if !dynamic && depth < 3 {
		if body, ok := c.funcs[prog]; ok && c.expanding[prog] < 3 {
			c.expanding[prog]++
			c.walkStmt(body)
			c.expanding[prog]--
		}
	}

	switch base {
	case "eval", "source", ".":
		c.possible = true
	case "trap":
		c.possible = true
		if len(argv) >= 2 && !isDynToken(argv[1]) {
			sub, _ := AnalyzeCommand(argv[1])
			c.invs = append(c.invs, sub...)
		}
	case "bash", "sh", "dash", "zsh", "ksh":
		// `bash -c <script>`: the payload is a program of its own.
		for i := 1; i < len(argv)-1; i++ {
			if argv[i] == "-c" && !isDynToken(argv[i+1]) {
				sub, subPossible := AnalyzeCommand(argv[i+1])
				c.invs = append(c.invs, sub...)
				if subPossible {
					c.possible = true
				}
				break
			}
		}
	}

	// Wrapper unwrapping: record the real program behind the wrapper.
	if unwrapped, ok := unwrapWrapper(base, argv); ok {
		c.invs = append(c.invs, Invocation{Argv: unwrapped, Dynamic: isDynToken(unwrapped[0])})
		if isDynToken(unwrapped[0]) {
			c.possible = true
		}
		// The unwrapped program may itself be a wrapper/interpreter.
		if depth < 3 {
			inner := &argvCollector{funcs: c.funcs, aliases: c.aliases, expanding: c.expanding}
			inner.invs = c.invs
			inner.possible = c.possible
			inner.record(unwrapped, false, depth+1)
			c.invs = inner.invs
			c.possible = inner.possible
		}
	}
}

func isDynToken(tok string) bool { return strings.Contains(tok, dynPlaceholder) }

// unwrapWrapper returns the argv behind a known wrapper program, if the
// wrapper is present and a real program follows. The classifier is
// intentionally approximate for option parsing (documented heuristics):
// unknown flag shapes degrade to "no unwrap" (the wrapper invocation
// itself is still recorded, and Possible is NOT set — the token stream
// stays visible to pattern matching).
func unwrapWrapper(base string, argv []string) ([]string, bool) {
	rest := argv[1:]
	switch base {
	case "sudo":
		// Skip flags; -u/-g/-p/-h/-C/-T take a separate argument.
		for len(rest) > 0 {
			t := rest[0]
			if t == "--" {
				rest = rest[1:]
				break
			}
			if !strings.HasPrefix(t, "-") || t == "-" {
				break
			}
			name := t
			if i := strings.IndexByte(name, '='); i >= 0 {
				rest = rest[1:]
				continue
			}
			switch name {
			case "-u", "-g", "-p", "-h", "-C", "-T":
				if len(rest) < 2 {
					return nil, false
				}
				rest = rest[2:]
			default:
				rest = rest[1:]
			}
		}
	case "env":
		for len(rest) > 0 {
			t := rest[0]
			if strings.HasPrefix(t, "-") && t != "-" {
				if t == "-u" || t == "-C" {
					if len(rest) < 2 {
						return nil, false
					}
					rest = rest[2:]
					continue
				}
				rest = rest[1:]
				continue
			}
			if strings.Contains(t, "=") && !strings.HasPrefix(t, "=") {
				rest = rest[1:]
				continue
			}
			break
		}
	case "nice":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			if rest[0] == "-n" || rest[0] == "--adjustment" {
				if len(rest) < 2 {
					return nil, false
				}
				rest = rest[2:]
				continue
			}
			rest = rest[1:]
		}
	case "stdbuf":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			t := rest[0]
			if t == "-i" || t == "-o" || t == "-e" {
				if len(rest) < 2 {
					return nil, false
				}
				rest = rest[2:]
				continue
			}
			rest = rest[1:]
		}
	case "timeout":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			t := rest[0]
			if strings.Contains(t, "=") {
				rest = rest[1:]
				continue
			}
			switch t {
			case "-k", "--kill-after", "-s", "--signal":
				if len(rest) < 2 {
					return nil, false
				}
				rest = rest[2:]
			default:
				rest = rest[1:]
			}
		}
		if len(rest) > 0 {
			rest = rest[1:] // the duration operand
		}
	case "xargs":
		for len(rest) > 0 && strings.HasPrefix(rest[0], "-") {
			t := rest[0]
			if strings.Contains(t, "=") {
				rest = rest[1:]
				continue
			}
			switch t {
			case "-I", "-i", "-a", "-d", "-E", "-L", "-l", "-n", "-P", "-s":
				if len(rest) < 2 {
					return nil, false
				}
				rest = rest[2:]
			default:
				rest = rest[1:]
			}
		}
	case "busybox":
		// next token is the program
	default:
		return nil, false
	}
	if len(rest) == 0 {
		return nil, false
	}
	return rest, true
}

// evalWord statically evaluates a word to a token. Dynamic parts become
// the placeholder (the whole token stays one argv slot).
func evalWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", true
	}
	var b strings.Builder
	dyn := false
	for _, part := range w.Parts {
		s, d := evalPart(part)
		b.WriteString(s)
		dyn = dyn || d
	}
	return b.String(), dyn
}

func evalPart(p syntax.WordPart) (string, bool) {
	switch t := p.(type) {
	case *syntax.Lit:
		return t.Value, false
	case *syntax.SglQuoted:
		return t.Value, false
	case *syntax.DblQuoted:
		var b strings.Builder
		dyn := false
		for _, part := range t.Parts {
			s, d := evalPart(part)
			b.WriteString(s)
			dyn = dyn || d
		}
		return b.String(), dyn
	case *syntax.ExtGlob:
		// Keep the pattern text as a literal token.
		var sb strings.Builder
		_ = syntax.NewPrinter().Print(&sb, t)
		return sb.String(), false
	default:
		// ParamExp, CmdSubst, ProcSubst, ArithmExp, TmplString, ...
		return dynPlaceholder, true
	}
}
