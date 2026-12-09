package helm

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template/parse"

	"github.com/google/uuid"

	"helm.sh/helm/v3/pkg/chart"
)

const (
	// Share one budget across the chart and any subcharts in a render.
	maxTemplateExpansion = 1 << 20
	maxRandomLength      = 4096
	randomAlpha          = "randAlpha"
	randomNumeric        = "randNumeric"
	randomBytes          = "randBytes"
	htpasswdFunction     = "htpasswd"
	bcryptFunction       = "bcrypt"
	bcryptMaxInput       = 72
)

var deterministicFunctions = regexp.MustCompile(
	`\b(rand\w+|shuffle|uuidv4|now|gen\w+|bcrypt|htpasswd)\b`,
)

type templateRewriter struct {
	source, name string
	edits        []replacement
	expansion    *int
	signers      map[parse.Pos]string
}

// applyDeterministicSubstitutions edits only supported calls in parsed chart source.
// In particular, quoted strings, including templates evaluated dynamically by tpl,
// are opaque. Preserve source line counts for Helm errors and finding attribution.
func applyDeterministicSubstitutions(data []byte, name string, expansion *int) []byte {
	source := string(data)
	if !deterministicFunctions.MatchString(source) {
		return data
	}
	trees := make(map[string]*parse.Tree)
	tree := parse.New(name)
	tree.Mode = parse.SkipFuncCheck
	if _, err := tree.Parse(source, "", "", trees); err != nil {
		return data
	}
	r := templateRewriter{source: source, name: name, expansion: expansion}
	// Definitions share the budget, so visit them in a stable order.
	for _, name := range slices.Sorted(maps.Keys(trees)) {
		r.walk(trees[name].Root)
	}
	if len(r.edits) == 0 {
		return data
	}
	slices.SortFunc(r.edits, func(a, b replacement) int { return a.start - b.start })
	var output strings.Builder
	end := 0
	for _, edit := range r.edits {
		output.WriteString(source[end:edit.start])
		output.WriteString(edit.text)
		end = edit.end
	}
	output.WriteString(source[end:])
	return []byte(output.String())
}

func (r *templateRewriter) walk(node parse.Node) parse.Node {
	switch n := node.(type) {
	case *parse.ListNode:
		if n != nil {
			for _, child := range n.Nodes {
				r.walk(child)
			}
		}
	case *parse.ActionNode:
		r.walk(n.Pipe)
	case *parse.IfNode:
		r.walkBranch(n.BranchNode)
	case *parse.RangeNode:
		r.walkBranch(n.BranchNode)
	case *parse.WithNode:
		r.walkBranch(n.BranchNode)
	case *parse.TemplateNode:
		r.walk(n.Pipe)
	case *parse.PipeNode:
		if n != nil {
			for i, command := range n.Cmds {
				r.walkCommand(command, i == 0)
			}
		}
	case *parse.ChainNode:
		n.Node = r.walk(n.Node)
	case *parse.IdentifierNode:
		if text := r.replace(n, nil, len(r.edits)); text != "" {
			return rewrittenOperand(n, text)
		}
	}
	return node
}

func (r *templateRewriter) walkBranch(branch parse.BranchNode) {
	r.walk(branch.Pipe)
	r.walk(branch.List)
	r.walk(branch.ElseList)
}

// rewrittenOperand is used only to print an already rewritten child into a
// parent expression. Helm parses the resulting source itself.
func rewrittenOperand(fn *parse.IdentifierNode, text string) *parse.IdentifierNode {
	return parse.NewIdentifier(text).SetPos(fn.Position())
}

func (r *templateRewriter) walkCommand(cmd *parse.CommandNode, first bool) {
	args := cmd.Args
	fn, isCall := args[0].(*parse.IdentifierNode)
	if isCall {
		args = args[1:]
	}
	start := len(r.edits)
	for i, arg := range args {
		args[i] = r.walk(arg)
	}
	// Subsequent stages receive a pipeline value as an implicit argument.
	if !isCall || !first {
		return
	}
	text := r.replace(fn, args, start)
	if text == "" {
		return
	}
	if kind := scannerSignerKind(fn.Ident, args); kind != "" {
		if r.signers == nil {
			r.signers = make(map[parse.Pos]string)
		}
		r.signers[cmd.Position()] = kind
	}
	cmd.Args = []parse.Node{rewrittenOperand(fn, text)}
}

func (r *templateRewriter) replace(fn *parse.IdentifierNode, args []parse.Node, nestedStart int) string {
	start := int(fn.Position())
	end := start + len(fn.Ident)
	// A successful parent replacement incorporates its already rewritten children.
	// Credit their growth when budgeting the parent, so it is counted only once.
	childGrowth := 0
	for _, edit := range r.edits[nestedStart:] {
		childGrowth += editGrowth(edit)
	}
	available := *r.expansion + childGrowth
	var expr string
	if isCertificateFunction(fn.Ident) {
		if len(args) > 0 {
			end = commandEnd(r.source, end)
		}
		// The writer's limit includes the original command. Bound that
		// span as well so a rejected candidate cannot copy a huge operand.
		if end-start > maxTemplateExpansion {
			return ""
		}
		expr = r.certificate(fn.Ident, args, end-start+available)
	} else {
		expr = r.expression(fn, args)
		if expr != "" && len(args) > 0 {
			end = commandEnd(r.source, end)
		}
	}
	if expr == "" {
		return ""
	}
	newlines := strings.Count(r.source[start:end], "\n") - strings.Count(expr, "\n")
	if newlines < 0 || len(expr)+newlines > end-start+available {
		return ""
	}
	growth := max(len(expr)+newlines-(end-start), 0) - childGrowth
	*r.expansion -= growth
	clear(r.edits[nestedStart:])
	r.edits = append(r.edits[:nestedStart], replacement{
		start: start, end: end, text: expr + strings.Repeat("\n", newlines),
	})
	return expr
}

func editGrowth(edit replacement) int {
	return max(len(edit.text)-(edit.end-edit.start), 0)
}

// commandEnd locates the end of an already parsed command, ignoring delimiters
// inside parenthesised arguments and quoted literals.
func commandEnd(source string, start int) int {
	depth := 0
	for i := start; i < len(source); i++ {
		switch source[i] {
		case '"', '\'', '`':
			token, _ := strconv.QuotedPrefix(source[i:])
			if token == "" {
				return start
			}
			i += len(token) - 1
		case '(':
			depth++
		case ')', '|', '}', '-':
			if depth == 0 && (source[i] != '-' || strings.HasPrefix(source[i:], "-}}")) {
				return start + len(strings.TrimRight(source[start:i], " \n\r\t"))
			}
			if source[i] == ')' {
				depth--
			}
		}
	}
	return len(source)
}

func (r *templateRewriter) expression(fn *parse.IdentifierNode, args []parse.Node) string {
	switch fn.Ident {
	case "now":
		if len(args) == 0 {
			return `(toDate "2006-01-02" "2000-01-01")`
		}
	case "uuidv4":
		if len(args) != 0 {
			return ""
		}
		id, err := uuid.NewRandomFromReader(rand.NewChaCha8(r.seed(fn)))
		if err != nil {
			return ""
		}
		return strconv.Quote(id.String())
	case "randInt":
		return r.integer(fn, args)
	case "randAlphaNum", randomAlpha, "randAscii", randomNumeric, randomBytes:
		return r.randomString(fn, args)
	case "shuffle":
		if len(args) == 1 {
			if value, ok := args[0].(*parse.StringNode); ok && len(value.Text) <= maxRandomLength {
				runes := []rune(value.Text)
				r.random(fn).Shuffle(len(runes), func(i, j int) { runes[i], runes[j] = runes[j], runes[i] })
				return strconv.Quote(string(runes))
			}
		}
	case bcryptFunction, htpasswdFunction:
		return passwordHash(fn.Ident, args)
	}
	return ""
}

func (r *templateRewriter) random(fn *parse.IdentifierNode) *rand.Rand {
	return rand.New(rand.NewChaCha8(r.seed(fn))) //nolint:gosec // Scan placeholders must repeat across renders.
}

func (r *templateRewriter) seed(fn *parse.IdentifierNode) [sha256.Size]byte {
	return sha256.Sum256([]byte(r.name + ":" + strconv.Itoa(int(fn.Position()))))
}

func (r *templateRewriter) integer(fn *parse.IdentifierNode, args []parse.Node) string {
	if len(args) != 2 {
		return ""
	}
	low, loOK := integerLiteral(args[0])
	high, hiOK := integerLiteral(args[1])
	width := uint64(high) - uint64(low)
	if !loOK || !hiOK || low >= high || width > uint64(^uint(0)>>1) {
		return ""
	}
	return strconv.FormatInt(low+r.random(fn).Int64N(int64(width)), 10)
}

func integerLiteral(node parse.Node) (int64, bool) {
	number, ok := node.(*parse.NumberNode)
	if !ok {
		return 0, false
	}
	// Restrict rewrites to integer syntax, leaving other numeric forms to Helm.
	n, err := strconv.ParseInt(number.Text, 0, strconv.IntSize)
	return n, err == nil
}

func (r *templateRewriter) randomString(fn *parse.IdentifierNode, args []parse.Node) string {
	if len(args) != 1 {
		return ""
	}
	length, ok := integerLiteral(args[0])
	if !ok {
		// Keep the previous scan output for simple variable and field lengths.
		switch args[0].(type) {
		case *parse.FieldNode, *parse.VariableNode:
			return r.legacyRandomString(fn)
		}
	}
	if !ok || length < 0 {
		return ""
	}
	if length > maxRandomLength {
		// The old rewrite also avoided allocating arbitrary sizes from charts.
		return r.legacyRandomString(fn)
	}
	random := r.random(fn)
	output := make([]byte, length)
	if fn.Ident == randomBytes {
		for i := range output {
			output[i] = byte(random.Uint64())
		}
		return strconv.Quote(base64.StdEncoding.EncodeToString(output))
	}
	alphabet := "abcdefghijklmnopqrstuvwxyz0123456789"
	switch fn.Ident {
	case randomAlpha:
		alphabet = "abcdefghijklmnopqrstuvwxyz"
	case randomNumeric:
		alphabet = "0123456789"
	}
	for i := range output {
		output[i] = alphabet[random.IntN(len(alphabet))]
	}
	return strconv.Quote(string(output))
}

func (r *templateRewriter) legacyRandomString(fn *parse.IdentifierNode) string {
	lines := sourceLines{source: r.source, line: 1}
	line := lines.lineOf(int(fn.Position()))
	if fn.Ident == randomNumeric {
		return fmt.Sprintf(`"%08d"`, line)
	}
	return fmt.Sprintf(`"ddscan%04d"`, line)
}

// A bcrypt hash of the public scanner placeholder, with Sprig's cost of 10.
// Using chart passwords to derive a predictable salt would expose a password
// verifier in scan payloads, so the original password only controls the guard.
//
//nolint:gosec // This hash is for a fixed public scanner placeholder.
const placeholderPasswordHash = "$2a$10$80BRbDTHNek2sqw0LkO5GeE9gq/nYG76lMWoM4ZF7rBYVZX1jjB8O"

func passwordHash(fn string, args []parse.Node) string {
	hash := placeholderPasswordHash
	if fn == htpasswdFunction {
		if len(args) != 2 {
			return ""
		}
		user, ok := args[0].(*parse.StringNode)
		if !ok || strings.Contains(user.Text, ":") {
			return ""
		}
		hash = user.Text + ":" + hash
	}
	if len(args) == 0 || fn == bcryptFunction && len(args) != 1 {
		return ""
	}
	switch password := args[len(args)-1].(type) {
	case *parse.StringNode:
		if len(password.Text) <= bcryptMaxInput {
			return strconv.Quote(hash)
		}
	case *parse.VariableNode, *parse.FieldNode:
		original := password.String()
		if fn == htpasswdFunction {
			original = args[0].String() + " " + original
		}
		return fmt.Sprintf("(or (and (kindIs \"string\" %[1]s) (le (len %[1]s) %[5]d) %[2]q) (%[3]s %[4]s))",
			password, hash, fn, original, bcryptMaxInput)
	}
	return ""
}

// makeDeterministic returns whether there is anything to retry without rewrites.
func makeDeterministic(ch *chart.Chart, expansion *int, enabled map[*chart.File]struct{}) bool {
	changed := false
	for _, file := range ch.Templates {
		if _, active := enabled[file]; enabled != nil && !active {
			continue
		}
		data := applyDeterministicSubstitutions(file.Data, ch.ChartFullPath()+"/"+file.Name, expansion)
		if len(data) != len(file.Data) || !bytes.Equal(data, file.Data) {
			file.Data = data
			changed = true
		}
	}
	for _, dep := range ch.Dependencies() {
		if makeDeterministic(dep, expansion, enabled) {
			changed = true
		}
	}
	return changed
}

// Helm loads sibling charts from a map. Order them before numbering templates
// so hashes of included templates receive the same stamps on each render.
func sortChartDependencies(ch *chart.Chart) {
	dependencies := ch.Dependencies()
	if len(dependencies) > 1 {
		aliases := make(map[*chart.Chart]string, len(dependencies))
		for _, dep := range dependencies {
			aliases[dep] = chartDependencyAlias(dep, ch.Metadata.Dependencies)
		}
		var unpackedDirs map[*chart.Chart]string
		slices.SortFunc(dependencies, func(a, b *chart.Chart) int {
			if order := strings.Compare(a.Name(), b.Name()); order != 0 {
				return order
			}
			if order := strings.Compare(aliases[a], aliases[b]); order != 0 {
				return order
			}
			if order := strings.Compare(a.Metadata.Version, b.Metadata.Version); order != 0 {
				return order
			}
			// The same chart version can appear in more than one archive or directory.
			if order := slices.CompareFunc(a.Raw, b.Raw, func(x, y *chart.File) int {
				if order := strings.Compare(x.Name, y.Name); order != 0 {
					return order
				}
				return bytes.Compare(x.Data, y.Data)
			}); order != 0 {
				return order
			}
			// Identical copies can report findings at different paths.
			if unpackedDirs == nil {
				unpackedDirs = unpackedDependencyDirs(ch)
			}
			return strings.Compare(unpackedDirs[a], unpackedDirs[b])
		})
		ch.SetDependencies(dependencies...)
	}
	for _, dep := range dependencies {
		sortChartDependencies(dep)
	}
}

// Helm applies aliases during install. Before install a loaded chart can
// satisfy multiple declarations, so use the first alias in lexical order.
func chartDependencyAlias(dep *chart.Chart, declarations []*chart.Dependency) string {
	var alias string
	for _, declaration := range declarations {
		if declaration == nil || declaration.Name != dep.Name() || !versionMatches(declaration.Version, dep.Metadata.Version) {
			continue
		}
		if declaration.Alias == "" {
			return ""
		}
		if alias == "" || declaration.Alias < alias {
			alias = declaration.Alias
		}
	}
	return alias
}
