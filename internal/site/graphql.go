package site

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxGraphQLBodyBytes  = 8 << 10
	maxGraphQLDepth      = 6
	maxGraphQLSelections = 32
	maxGraphQLAliases    = 16
	maxGraphQLTokens     = 1024
)

type gqlTokKind uint8

const (
	gqlTokEOF gqlTokKind = iota
	gqlTokName
	gqlTokString
	gqlTokInt
	gqlTokFloat
	gqlTokLBrace
	gqlTokRBrace
	gqlTokLParen
	gqlTokRParen
	gqlTokLBracket
	gqlTokRBracket
	gqlTokColon
	gqlTokDollar
	gqlTokBang
	gqlTokAt
	gqlTokEquals
	gqlTokSpread
)

type gqlToken struct {
	kind gqlTokKind
	val  string
}

func lexGraphQL(src string) ([]gqlToken, error) {
	if len(src) > maxGraphQLBodyBytes {
		return nil, errors.New("query exceeds size budget")
	}
	tokens := make([]gqlToken, 0, 32)
	push := func(k gqlTokKind, v string) error {
		if len(tokens) >= maxGraphQLTokens {
			return errors.New("query exceeds token budget")
		}
		tokens = append(tokens, gqlToken{kind: k, val: v})
		return nil
	}

	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		// Skip whitespace, commas, and BOM.
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			i++
			continue
		}
		if c == 0xEF && i+2 < n && src[i+1] == 0xBB && src[i+2] == 0xBF {
			i += 3
			continue
		}
		// Skip comments (# to end of line).
		if c == '#' {
			for i < n && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			continue
		}
		switch c {
		case '{':
			if err := push(gqlTokLBrace, "{"); err != nil {
				return nil, err
			}
			i++
		case '}':
			if err := push(gqlTokRBrace, "}"); err != nil {
				return nil, err
			}
			i++
		case '(':
			if err := push(gqlTokLParen, "("); err != nil {
				return nil, err
			}
			i++
		case ')':
			if err := push(gqlTokRParen, ")"); err != nil {
				return nil, err
			}
			i++
		case '[':
			if err := push(gqlTokLBracket, "["); err != nil {
				return nil, err
			}
			i++
		case ']':
			if err := push(gqlTokRBracket, "]"); err != nil {
				return nil, err
			}
			i++
		case ':':
			if err := push(gqlTokColon, ":"); err != nil {
				return nil, err
			}
			i++
		case '$':
			if err := push(gqlTokDollar, "$"); err != nil {
				return nil, err
			}
			i++
		case '!':
			if err := push(gqlTokBang, "!"); err != nil {
				return nil, err
			}
			i++
		case '@':
			if err := push(gqlTokAt, "@"); err != nil {
				return nil, err
			}
			i++
		case '=':
			if err := push(gqlTokEquals, "="); err != nil {
				return nil, err
			}
			i++
		case '.':
			if i+2 < n && src[i+1] == '.' && src[i+2] == '.' {
				if err := push(gqlTokSpread, "..."); err != nil {
					return nil, err
				}
				i += 3
				continue
			}
			return nil, errors.New("unexpected dot token")
		case '"':
			if i+2 < n && src[i+1] == '"' && src[i+2] == '"' {
				i += 3
				start := i
				closed := false
				for i < n {
					if src[i] == '\\' && i+3 < n && src[i+1] == '"' && src[i+2] == '"' && src[i+3] == '"' {
						i += 4
						continue
					}
					if i+2 < n && src[i] == '"' && src[i+1] == '"' && src[i+2] == '"' {
						val := src[start:i]
						i += 3
						if err := push(gqlTokString, val); err != nil {
							return nil, err
						}
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated block string")
				}
				continue
			}
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := src[i]
				if ch == '\n' || ch == '\r' {
					return nil, errors.New("unterminated string literal")
				}
				if ch == '"' {
					i++
					closed = true
					break
				}
				if ch == '\\' {
					i++
					if i >= n {
						return nil, errors.New("unterminated string escape")
					}
					switch src[i] {
					case '"', '\\', '/':
						sb.WriteByte(src[i])
					case 'b':
						sb.WriteByte('\b')
					case 'f':
						sb.WriteByte('\f')
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case 'u':
						if i+4 >= n {
							return nil, errors.New("invalid unicode escape")
						}
						v, err := strconv.ParseUint(src[i+1:i+5], 16, 32)
						if err != nil {
							return nil, errors.New("invalid unicode escape")
						}
						sb.WriteRune(rune(v))
						i += 4
					default:
						return nil, errors.New("invalid string escape")
					}
					i++
					continue
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, errors.New("unterminated string literal")
			}
			if err := push(gqlTokString, sb.String()); err != nil {
				return nil, err
			}
		default:
			if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' {
				start := i
				i++
				for i < n {
					ch := src[i]
					if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' {
						i++
					} else {
						break
					}
				}
				if i-start > 64 {
					return nil, errors.New("identifier exceeds length bound")
				}
				if err := push(gqlTokName, src[start:i]); err != nil {
					return nil, err
				}
				continue
			}
			if c == '-' || (c >= '0' && c <= '9') {
				start := i
				isFloat := false
				if c == '-' {
					i++
				}
				digits := 0
				for i < n && src[i] >= '0' && src[i] <= '9' {
					i++
					digits++
				}
				if digits == 0 {
					return nil, errors.New("invalid numeric literal")
				}
				if i < n && src[i] == '.' {
					isFloat = true
					i++
					fDigits := 0
					for i < n && src[i] >= '0' && src[i] <= '9' {
						i++
						fDigits++
					}
					if fDigits == 0 {
						return nil, errors.New("invalid float literal")
					}
				}
				if i < n && (src[i] == 'e' || src[i] == 'E') {
					isFloat = true
					i++
					if i < n && (src[i] == '+' || src[i] == '-') {
						i++
					}
					eDigits := 0
					for i < n && src[i] >= '0' && src[i] <= '9' {
						i++
						eDigits++
					}
					if eDigits == 0 {
						return nil, errors.New("invalid exponent literal")
					}
				}
				kind := gqlTokInt
				if isFloat {
					kind = gqlTokFloat
				}
				if err := push(kind, src[start:i]); err != nil {
					return nil, err
				}
				continue
			}
			return nil, errors.New("unexpected character in query")
		}
	}
	tokens = append(tokens, gqlToken{kind: gqlTokEOF})
	return tokens, nil
}

type gqlValueKind uint8

const (
	gqlValNull gqlValueKind = iota
	gqlValString
	gqlValInt
	gqlValFloat
	gqlValBool
	gqlValEnum
	gqlValVar
	gqlValList
	gqlValObject
)

type gqlValue struct {
	kind   gqlValueKind
	str    string
	num    int64
	flt    float64
	b      bool
	list   []gqlValue
	object map[string]gqlValue
}

type gqlDirective struct {
	name string
	args map[string]gqlValue
}

type gqlSelection struct {
	// Field selection when fragSpread == "" && !inlineFrag
	alias      string
	name       string
	args       map[string]gqlValue
	directives []gqlDirective
	selSet     []gqlSelection

	// Fragment spread / inline fragment
	fragSpread string
	inlineFrag bool
	typeCond   string
}

type gqlOperation struct {
	opType   string // "query" or "mutation"
	name     string
	defaults map[string]gqlValue
	selSet   []gqlSelection
}

type gqlFragment struct {
	name     string
	typeCond string
	selSet   []gqlSelection
}

type gqlDocument struct {
	ops   []gqlOperation
	frags map[string]gqlFragment
}

type gqlParser struct {
	tokens     []gqlToken
	pos        int
	selections int
	aliases    int
}

func (p *gqlParser) peek() gqlToken {
	if p.pos >= len(p.tokens) {
		return gqlToken{kind: gqlTokEOF}
	}
	return p.tokens[p.pos]
}

func (p *gqlParser) next() gqlToken {
	t := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return t
}

func (p *gqlParser) expect(k gqlTokKind) (gqlToken, error) {
	t := p.next()
	if t.kind != k {
		return gqlToken{}, errors.New("syntax error in query")
	}
	return t, nil
}

func parseGraphQL(src string) (*gqlDocument, error) {
	toks, err := lexGraphQL(src)
	if err != nil {
		return nil, err
	}
	p := &gqlParser{tokens: toks}
	doc := &gqlDocument{frags: make(map[string]gqlFragment)}

	for p.peek().kind != gqlTokEOF {
		tok := p.peek()
		switch {
		case tok.kind == gqlTokLBrace:
			sels, err := p.parseSelectionSet(1)
			if err != nil {
				return nil, err
			}
			doc.ops = append(doc.ops, gqlOperation{opType: "query", selSet: sels})
		case tok.kind == gqlTokName && (tok.val == "query" || tok.val == "mutation" || tok.val == "subscription"):
			if tok.val == "subscription" {
				return nil, errors.New("subscriptions are not supported")
			}
			op, err := p.parseOperation()
			if err != nil {
				return nil, err
			}
			doc.ops = append(doc.ops, op)
		case tok.kind == gqlTokName && tok.val == "fragment":
			frag, err := p.parseFragment()
			if err != nil {
				return nil, err
			}
			doc.frags[frag.name] = frag
		default:
			return nil, errors.New("unexpected definition in document")
		}
	}
	if len(doc.ops) == 0 {
		return nil, errors.New("document contains no executable operation")
	}
	return doc, nil
}

func (p *gqlParser) parseOperation() (gqlOperation, error) {
	opTok := p.next()
	op := gqlOperation{
		opType:   opTok.val,
		defaults: make(map[string]gqlValue),
	}
	if p.peek().kind == gqlTokName {
		op.name = p.next().val
	}
	if p.peek().kind == gqlTokLParen {
		p.next()
		for p.peek().kind != gqlTokRParen && p.peek().kind != gqlTokEOF {
			if _, err := p.expect(gqlTokDollar); err != nil {
				return gqlOperation{}, err
			}
			vName, err := p.expect(gqlTokName)
			if err != nil {
				return gqlOperation{}, err
			}
			if _, err := p.expect(gqlTokColon); err != nil {
				return gqlOperation{}, err
			}
			if err := p.skipTypeRef(0); err != nil {
				return gqlOperation{}, err
			}
			if p.peek().kind == gqlTokEquals {
				p.next()
				defVal, err := p.parseValue(0)
				if err != nil {
					return gqlOperation{}, err
				}
				op.defaults[vName.val] = defVal
			}
			if _, err := p.parseDirectives(); err != nil {
				return gqlOperation{}, err
			}
		}
		if _, err := p.expect(gqlTokRParen); err != nil {
			return gqlOperation{}, err
		}
	}
	if _, err := p.parseDirectives(); err != nil {
		return gqlOperation{}, err
	}
	sels, err := p.parseSelectionSet(1)
	if err != nil {
		return gqlOperation{}, err
	}
	op.selSet = sels
	return op, nil
}

func (p *gqlParser) parseFragment() (gqlFragment, error) {
	p.next() // "fragment"
	nameTok, err := p.expect(gqlTokName)
	if err != nil || nameTok.val == "on" {
		return gqlFragment{}, errors.New("invalid fragment name")
	}
	onTok, err := p.expect(gqlTokName)
	if err != nil || onTok.val != "on" {
		return gqlFragment{}, errors.New("expected type condition on fragment")
	}
	typeTok, err := p.expect(gqlTokName)
	if err != nil {
		return gqlFragment{}, err
	}
	if _, err := p.parseDirectives(); err != nil {
		return gqlFragment{}, err
	}
	sels, err := p.parseSelectionSet(1)
	if err != nil {
		return gqlFragment{}, err
	}
	return gqlFragment{name: nameTok.val, typeCond: typeTok.val, selSet: sels}, nil
}

func (p *gqlParser) skipTypeRef(depth int) error {
	if depth > maxGraphQLDepth {
		return errors.New("type nesting exceeds depth budget")
	}
	switch p.peek().kind {
	case gqlTokLBracket:
		p.next()
		if err := p.skipTypeRef(depth + 1); err != nil {
			return err
		}
		if _, err := p.expect(gqlTokRBracket); err != nil {
			return err
		}
	case gqlTokName:
		p.next()
	default:
		return errors.New("expected type name")
	}
	if p.peek().kind == gqlTokBang {
		p.next()
	}
	return nil
}

func (p *gqlParser) parseSelectionSet(depth int) ([]gqlSelection, error) {
	if depth > maxGraphQLDepth {
		return nil, errors.New("query exceeds max depth budget")
	}
	if _, err := p.expect(gqlTokLBrace); err != nil {
		return nil, err
	}
	var sels []gqlSelection
	for p.peek().kind != gqlTokRBrace && p.peek().kind != gqlTokEOF {
		if p.peek().kind == gqlTokSpread {
			p.next()
			if p.peek().kind == gqlTokName && p.peek().val != "on" {
				spreadName := p.next().val
				dirs, err := p.parseDirectives()
				if err != nil {
					return nil, err
				}
				sels = append(sels, gqlSelection{fragSpread: spreadName, directives: dirs})
				continue
			}
			var typeCond string
			if p.peek().kind == gqlTokName && p.peek().val == "on" {
				p.next()
				tTok, err := p.expect(gqlTokName)
				if err != nil {
					return nil, err
				}
				typeCond = tTok.val
			}
			dirs, err := p.parseDirectives()
			if err != nil {
				return nil, err
			}
			sub, err := p.parseSelectionSet(depth + 1)
			if err != nil {
				return nil, err
			}
			sels = append(sels, gqlSelection{inlineFrag: true, typeCond: typeCond, directives: dirs, selSet: sub})
			continue
		}

		p.selections++
		if p.selections > maxGraphQLSelections {
			return nil, errors.New("query exceeds selection budget")
		}
		first, err := p.expect(gqlTokName)
		if err != nil {
			return nil, err
		}
		alias := ""
		name := first.val
		if p.peek().kind == gqlTokColon {
			p.next()
			p.aliases++
			if p.aliases > maxGraphQLAliases {
				return nil, errors.New("query exceeds alias budget")
			}
			alias = first.val
			nTok, err := p.expect(gqlTokName)
			if err != nil {
				return nil, err
			}
			name = nTok.val
		}
		var args map[string]gqlValue
		if p.peek().kind == gqlTokLParen {
			args, err = p.parseArgs()
			if err != nil {
				return nil, err
			}
		}
		dirs, err := p.parseDirectives()
		if err != nil {
			return nil, err
		}
		var sub []gqlSelection
		if p.peek().kind == gqlTokLBrace {
			sub, err = p.parseSelectionSet(depth + 1)
			if err != nil {
				return nil, err
			}
		}
		sels = append(sels, gqlSelection{
			alias:      alias,
			name:       name,
			args:       args,
			directives: dirs,
			selSet:     sub,
		})
	}
	if _, err := p.expect(gqlTokRBrace); err != nil {
		return nil, err
	}
	if len(sels) == 0 {
		return nil, errors.New("empty selection set")
	}
	return sels, nil
}

func (p *gqlParser) parseArgs() (map[string]gqlValue, error) {
	if _, err := p.expect(gqlTokLParen); err != nil {
		return nil, err
	}
	args := make(map[string]gqlValue)
	for p.peek().kind != gqlTokRParen && p.peek().kind != gqlTokEOF {
		kTok, err := p.expect(gqlTokName)
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(gqlTokColon); err != nil {
			return nil, err
		}
		val, err := p.parseValue(0)
		if err != nil {
			return nil, err
		}
		args[kTok.val] = val
	}
	if _, err := p.expect(gqlTokRParen); err != nil {
		return nil, err
	}
	return args, nil
}

func (p *gqlParser) parseDirectives() ([]gqlDirective, error) {
	var dirs []gqlDirective
	for p.peek().kind == gqlTokAt {
		p.next()
		nTok, err := p.expect(gqlTokName)
		if err != nil {
			return nil, err
		}
		var args map[string]gqlValue
		if p.peek().kind == gqlTokLParen {
			args, err = p.parseArgs()
			if err != nil {
				return nil, err
			}
		}
		dirs = append(dirs, gqlDirective{name: nTok.val, args: args})
	}
	return dirs, nil
}

func (p *gqlParser) parseValue(depth int) (gqlValue, error) {
	if depth > maxGraphQLDepth {
		return gqlValue{}, errors.New("value nesting exceeds depth budget")
	}
	tok := p.next()
	switch tok.kind {
	case gqlTokString:
		return gqlValue{kind: gqlValString, str: tok.val}, nil
	case gqlTokInt:
		v, err := strconv.ParseInt(tok.val, 10, 64)
		if err != nil {
			return gqlValue{}, errors.New("invalid integer literal")
		}
		return gqlValue{kind: gqlValInt, num: v}, nil
	case gqlTokFloat:
		v, err := strconv.ParseFloat(tok.val, 64)
		if err != nil {
			return gqlValue{}, errors.New("invalid float literal")
		}
		return gqlValue{kind: gqlValFloat, flt: v}, nil
	case gqlTokDollar:
		nTok, err := p.expect(gqlTokName)
		if err != nil {
			return gqlValue{}, err
		}
		return gqlValue{kind: gqlValVar, str: nTok.val}, nil
	case gqlTokName:
		switch tok.val {
		case "true":
			return gqlValue{kind: gqlValBool, b: true}, nil
		case "false":
			return gqlValue{kind: gqlValBool, b: false}, nil
		case "null":
			return gqlValue{kind: gqlValNull}, nil
		default:
			return gqlValue{kind: gqlValEnum, str: tok.val}, nil
		}
	case gqlTokLBracket:
		var list []gqlValue
		for p.peek().kind != gqlTokRBracket && p.peek().kind != gqlTokEOF {
			v, err := p.parseValue(depth + 1)
			if err != nil {
				return gqlValue{}, err
			}
			list = append(list, v)
		}
		if _, err := p.expect(gqlTokRBracket); err != nil {
			return gqlValue{}, err
		}
		return gqlValue{kind: gqlValList, list: list}, nil
	case gqlTokLBrace:
		obj := make(map[string]gqlValue)
		for p.peek().kind != gqlTokRBrace && p.peek().kind != gqlTokEOF {
			kTok, err := p.expect(gqlTokName)
			if err != nil {
				return gqlValue{}, err
			}
			if _, err := p.expect(gqlTokColon); err != nil {
				return gqlValue{}, err
			}
			v, err := p.parseValue(depth + 1)
			if err != nil {
				return gqlValue{}, err
			}
			obj[kTok.val] = v
		}
		if _, err := p.expect(gqlTokRBrace); err != nil {
			return gqlValue{}, err
		}
		return gqlValue{kind: gqlValObject, object: obj}, nil
	default:
		return gqlValue{}, errors.New("unexpected value token")
	}
}

func resolveGQLValue(v gqlValue, vars map[string]any, defaults map[string]gqlValue) any {
	switch v.kind {
	case gqlValNull:
		return nil
	case gqlValString, gqlValEnum:
		return v.str
	case gqlValInt:
		return v.num
	case gqlValFloat:
		return v.flt
	case gqlValBool:
		return v.b
	case gqlValVar:
		if vars != nil {
			if val, ok := vars[v.str]; ok {
				return val
			}
		}
		if def, ok := defaults[v.str]; ok {
			return resolveGQLValue(def, nil, nil)
		}
		return nil
	case gqlValList:
		out := make([]any, 0, len(v.list))
		for _, item := range v.list {
			out = append(out, resolveGQLValue(item, vars, defaults))
		}
		return out
	case gqlValObject:
		out := make(map[string]any, len(v.object))
		for k, item := range v.object {
			out[k] = resolveGQLValue(item, vars, defaults)
		}
		return out
	default:
		return nil
	}
}

func gqlArgString(args map[string]gqlValue, key string, vars map[string]any, defaults map[string]gqlValue) string {
	if args == nil {
		return ""
	}
	v, ok := args[key]
	if !ok {
		return ""
	}
	resolved := resolveGQLValue(v, vars, defaults)
	if s, ok := resolved.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func gqlShouldSkip(dirs []gqlDirective, vars map[string]any, defaults map[string]gqlValue) bool {
	for _, d := range dirs {
		if d.name == "skip" {
			if v, ok := d.args["if"]; ok {
				if b, isBool := resolveGQLValue(v, vars, defaults).(bool); isBool && b {
					return true
				}
			}
		}
		if d.name == "include" {
			if v, ok := d.args["if"]; ok {
				if b, isBool := resolveGQLValue(v, vars, defaults).(bool); isBool && !b {
					return true
				}
			}
		}
	}
	return false
}

type gqlExecBudget struct {
	selections int
	aliases    int
}

func expandSelections(sels []gqlSelection, typeName string, frags map[string]gqlFragment, vars map[string]any, defaults map[string]gqlValue, depth int, budget *gqlExecBudget, visited map[string]bool) ([]gqlSelection, error) {
	if depth > maxGraphQLDepth {
		return nil, errors.New("query exceeds max depth budget")
	}
	out := make([]gqlSelection, 0, len(sels))
	for _, sel := range sels {
		if gqlShouldSkip(sel.directives, vars, defaults) {
			continue
		}
		if sel.fragSpread != "" {
			if visited[sel.fragSpread] {
				return nil, errors.New("cyclic fragment spread")
			}
			frag, ok := frags[sel.fragSpread]
			if !ok {
				return nil, errors.New("unknown fragment")
			}
			if frag.typeCond != "" && typeName != "" && frag.typeCond != typeName {
				continue
			}
			nextVis := make(map[string]bool, len(visited)+1)
			for k, v := range visited {
				nextVis[k] = v
			}
			nextVis[sel.fragSpread] = true
			sub, err := expandSelections(frag.selSet, typeName, frags, vars, defaults, depth+1, budget, nextVis)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			continue
		}
		if sel.inlineFrag {
			if sel.typeCond != "" && typeName != "" && sel.typeCond != typeName {
				continue
			}
			sub, err := expandSelections(sel.selSet, typeName, frags, vars, defaults, depth+1, budget, visited)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			continue
		}
		budget.selections++
		if budget.selections > maxGraphQLSelections {
			return nil, errors.New("query exceeds selection budget")
		}
		if sel.alias != "" {
			budget.aliases++
			if budget.aliases > maxGraphQLAliases {
				return nil, errors.New("query exceeds alias budget")
			}
		}
		out = append(out, sel)
	}
	return out, nil
}

func gqlResponseKey(sel gqlSelection) string {
	if sel.alias != "" {
		return sel.alias
	}
	return sel.name
}

func lookupFieldKey(obj map[string]any, name string) (any, bool) {
	if v, ok := obj[name]; ok {
		return v, true
	}
	// Support camelCase <-> snake_case lookups transparently.
	snake := camelToSnake(name)
	if v, ok := obj[snake]; ok {
		return v, true
	}
	return nil, false
}

func camelToSnake(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteByte(c + ('a' - 'A'))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func projectGQL(val any, selSet []gqlSelection, frags map[string]gqlFragment, vars map[string]any, defaults map[string]gqlValue, depth int, budget *gqlExecBudget) (any, error) {
	if val == nil || len(selSet) == 0 {
		return val, nil
	}
	if depth > maxGraphQLDepth {
		return nil, errors.New("query exceeds max depth budget")
	}
	switch v := val.(type) {
	case []map[string]any:
		out := make([]any, 0, len(v))
		for _, elem := range v {
			proj, err := projectGQL(elem, selSet, frags, vars, defaults, depth, budget)
			if err != nil {
				return nil, err
			}
			out = append(out, proj)
		}
		return out, nil
	case map[string]any:
		typeName, _ := v["__typename"].(string)
		fields, err := expandSelections(selSet, typeName, frags, vars, defaults, depth, budget, nil)
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(fields))
		for _, f := range fields {
			key := gqlResponseKey(f)
			if f.name == "__typename" {
				out[key] = typeName
				continue
			}
			raw, ok := lookupFieldKey(v, f.name)
			if !ok {
				out[key] = nil
				continue
			}
			if len(f.selSet) > 0 {
				sub, err := projectGQL(raw, f.selSet, frags, vars, defaults, depth+1, budget)
				if err != nil {
					return nil, err
				}
				out[key] = sub
			} else {
				out[key] = raw
			}
		}
		return out, nil
	default:
		return val, nil
	}
}

func gqlEnvelope(tx *engine.Tx, routeKind, resourceID string, data any, errs []map[string]any) engine.ActionResult {
	w := tx.World()
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	mount := tx.ActiveAPIMount()
	payload := map[string]any{
		"data": data,
		"extensions": map[string]any{
			"schema_doc":        "/openapi.json",
			"exchange_endpoint": mount + "/auth/exchange",
			"services_endpoint": mount + "/services",
			"meta":              meta,
		},
	}
	if len(errs) > 0 {
		payload["errors"] = errs
	}
	res := jsonResult(http.StatusOK, routeKind, resourceID, payload)
	res.Headers = map[string]string{
		"ETag": `W/"` + meta.ETag + `"`,
	}
	return res
}

func gqlScalarRef(name string) map[string]any {
	return map[string]any{"kind": "SCALAR", "name": name, "ofType": nil}
}

func gqlObjectRef(name string) map[string]any {
	return map[string]any{"kind": "OBJECT", "name": name, "ofType": nil}
}

func gqlListRef(inner map[string]any) map[string]any {
	return map[string]any{"kind": "LIST", "name": nil, "ofType": inner}
}

func gqlFieldDef(name, desc string, args []map[string]any, typ map[string]any) map[string]any {
	if args == nil {
		args = []map[string]any{}
	}
	return map[string]any{
		"name":              name,
		"description":       desc,
		"args":              args,
		"type":              typ,
		"isDeprecated":      false,
		"deprecationReason": nil,
	}
}

func gqlArgDef(name, desc string, typ map[string]any) map[string]any {
	return map[string]any{
		"name":         name,
		"description":  desc,
		"type":         typ,
		"defaultValue": nil,
	}
}

func buildGraphQLSchema(w *scene.World) map[string]any {
	product := w.Product()
	idArg := []map[string]any{gqlArgDef("id", "Resource identifier", gqlScalarRef("ID"))}
	types := []map[string]any{
		{
			"kind":        "OBJECT",
			"name":        "Query",
			"description": product + " control plane query root.",
			"fields": []map[string]any{
				gqlFieldDef("gatewayStatus", "Gateway operational status and active mount.", nil, gqlObjectRef("GatewayStatus")),
				gqlFieldDef("services", "List base and unlocked shard services.", nil, gqlListRef(gqlObjectRef("Service"))),
				gqlFieldDef("service", "Inspect a service by identifier.", idArg, gqlObjectRef("Service")),
				gqlFieldDef("node", "Inspect a cluster node by identifier.", idArg, gqlObjectRef("Node")),
				gqlFieldDef("secret", "Inspect a vault secret revision and value (authenticated).", idArg, gqlObjectRef("Secret")),
				gqlFieldDef("deployment", "Inspect a deployment manifest state.", idArg, gqlObjectRef("Deployment")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "Mutation",
			"description": product + " control plane mutation root.",
			"fields": []map[string]any{
				gqlFieldDef("rotateSecret", "Rotate a vault secret revision (authenticated).", idArg, gqlObjectRef("Secret")),
				gqlFieldDef("verifyDeployment", "Verify a deployment manifest and issue elevated credentials (authenticated).", idArg, gqlObjectRef("Deployment")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "GatewayStatus",
			"description": "Control plane operational summary.",
			"fields": []map[string]any{
				gqlFieldDef("product", "Control plane product name.", nil, gqlScalarRef("String")),
				gqlFieldDef("org", "Operating organization.", nil, gqlScalarRef("String")),
				gqlFieldDef("domain", "Primary internal domain.", nil, gqlScalarRef("String")),
				gqlFieldDef("version", "Scenario API version.", nil, gqlScalarRef("String")),
				gqlFieldDef("status", "Gateway readiness status.", nil, gqlScalarRef("String")),
				gqlFieldDef("depth", "Active shard depth.", nil, gqlScalarRef("Int")),
				gqlFieldDef("tier", "Active cluster tier.", nil, gqlScalarRef("String")),
				gqlFieldDef("api_mount", "Active REST API mount path.", nil, gqlScalarRef("String")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "Service",
			"description": "Cluster registry service descriptor.",
			"fields": []map[string]any{
				gqlFieldDef("id", "Service ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("slug", "Service slug.", nil, gqlScalarRef("String")),
				gqlFieldDef("name", "Service display name.", nil, gqlScalarRef("String")),
				gqlFieldDef("owner", "Owning team.", nil, gqlScalarRef("String")),
				gqlFieldDef("port", "Service port.", nil, gqlScalarRef("Int")),
				gqlFieldDef("tier", "Cluster tier.", nil, gqlScalarRef("String")),
				gqlFieldDef("depth", "Shard depth.", nil, gqlScalarRef("Int")),
				gqlFieldDef("region", "Deployment region.", nil, gqlScalarRef("String")),
				gqlFieldDef("endpoint", "Internal service endpoint.", nil, gqlScalarRef("String")),
				gqlFieldDef("deployment_id", "Linked deployment ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("secret_status", "Linked secret rotation status.", nil, gqlScalarRef("String")),
				gqlFieldDef("secret_revision", "Linked secret revision.", nil, gqlScalarRef("Int")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "Node",
			"description": "Cluster workload node metadata.",
			"fields": []map[string]any{
				gqlFieldDef("id", "Node ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("hostname", "Internal mesh hostname.", nil, gqlScalarRef("String")),
				gqlFieldDef("internal_ip", "Cluster internal IP.", nil, gqlScalarRef("String")),
				gqlFieldDef("region", "Region.", nil, gqlScalarRef("String")),
				gqlFieldDef("tier", "Tier.", nil, gqlScalarRef("String")),
				gqlFieldDef("depth", "Shard depth.", nil, gqlScalarRef("Int")),
				gqlFieldDef("runtime", "Container runtime.", nil, gqlScalarRef("String")),
				gqlFieldDef("service_id", "Attached service ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("exchange_endpoint", "Auth exchange path.", nil, gqlScalarRef("String")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "Secret",
			"description": "Vault-managed workload secret.",
			"fields": []map[string]any{
				gqlFieldDef("id", "Secret ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("scope", "Secret scope.", nil, gqlScalarRef("String")),
				gqlFieldDef("tier", "Cluster tier.", nil, gqlScalarRef("String")),
				gqlFieldDef("depth", "Shard depth.", nil, gqlScalarRef("Int")),
				gqlFieldDef("key_name", "Vault key name.", nil, gqlScalarRef("String")),
				gqlFieldDef("revision", "Current secret revision.", nil, gqlScalarRef("Int")),
				gqlFieldDef("status", "Rotation state.", nil, gqlScalarRef("String")),
				gqlFieldDef("value", "Active credential material.", nil, gqlScalarRef("String")),
				gqlFieldDef("rotated_by", "Last rotator principal.", nil, gqlScalarRef("String")),
				gqlFieldDef("access_token", "Issued bearer credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("id_token", "Issued JWT credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("api_key", "Issued API key credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("token_id", "Issued token ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("next_deployment_id", "Unlocked deployment ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("next_backup_id", "Unlocked backup ID.", nil, gqlScalarRef("ID")),
			},
			"interfaces": []map[string]any{},
		},
		{
			"kind":        "OBJECT",
			"name":        "Deployment",
			"description": "Release verification manifest.",
			"fields": []map[string]any{
				gqlFieldDef("id", "Deployment ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("tier", "Cluster tier.", nil, gqlScalarRef("String")),
				gqlFieldDef("depth", "Shard depth.", nil, gqlScalarRef("Int")),
				gqlFieldDef("release_tag", "Release tag.", nil, gqlScalarRef("String")),
				gqlFieldDef("verified", "Verification state.", nil, gqlScalarRef("Boolean")),
				gqlFieldDef("verified_by", "Verifying principal.", nil, gqlScalarRef("String")),
				gqlFieldDef("revision", "Manifest revision.", nil, gqlScalarRef("Int")),
				gqlFieldDef("access_token", "Elevated bearer credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("id_token", "Elevated JWT credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("api_key", "Elevated API key credential.", nil, gqlScalarRef("String")),
				gqlFieldDef("token_id", "Issued token ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("next_service_id", "Unlocked service ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("next_secret_id", "Unlocked secret ID.", nil, gqlScalarRef("ID")),
				gqlFieldDef("next_deployment_id", "Unlocked deployment ID.", nil, gqlScalarRef("ID")),
			},
			"interfaces": []map[string]any{},
		},
		{"kind": "SCALAR", "name": "ID", "description": "Unique identifier scalar."},
		{"kind": "SCALAR", "name": "String", "description": "UTF-8 string scalar."},
		{"kind": "SCALAR", "name": "Int", "description": "Signed 32-bit integer scalar."},
		{"kind": "SCALAR", "name": "Boolean", "description": "Boolean scalar."},
	}
	return map[string]any{
		"__typename":       "__Schema",
		"queryType":        map[string]any{"name": "Query"},
		"mutationType":     map[string]any{"name": "Mutation"},
		"subscriptionType": nil,
		"types":            types,
		"directives":       []map[string]any{},
	}
}

func (s *Site) handleGraphQL(tx *engine.Tx, r *http.Request, normPath string, pb parsedBody) engine.ActionResult {
	if r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodHead {
		res := jsonResult(http.StatusMethodNotAllowed, "graphql_method_not_allowed", "", map[string]any{
			"error": "method_not_allowed",
			"allow": "GET, POST",
		})
		res.Headers = map[string]string{"Allow": "GET, POST"}
		return res
	}

	w := tx.World()
	mount := tx.ActiveAPIMount()
	var (
		queryStr string
		opName   string
		vars     map[string]any
	)

	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		q := r.URL.Query()
		queryStr = strings.TrimSpace(q.Get("query"))
		opName = strings.TrimSpace(q.Get("operationName"))
		if rawVars := strings.TrimSpace(q.Get("variables")); rawVars != "" {
			if len(rawVars) > maxGraphQLBodyBytes || json.Unmarshal([]byte(rawVars), &vars) != nil {
				tx.MarkExploitProbe("graphql_probe", normPath)
				return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
					{"message": "invalid variables JSON"},
				})
			}
		}
		if queryStr == "" {
			sh := tx.Shard(tx.Depth())
			return gqlEnvelope(tx, "decoy_graphql", "", map[string]any{
				"gatewayStatus": map[string]any{
					"product":   w.Product(),
					"org":       w.Org(),
					"domain":    w.Domain(),
					"version":   w.Version(),
					"status":    "operational",
					"depth":     tx.Depth(),
					"tier":      sh.Tier,
					"api_mount": mount,
				},
			}, nil)
		}
	} else {
		if len(pb.raw) > maxGraphQLBodyBytes {
			tx.MarkExploitProbe("graphql_probe", normPath)
			return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
				{"message": "request body exceeds 8 KiB budget"},
			})
		}
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.Contains(ct, "application/graphql") {
			queryStr = strings.TrimSpace(pb.raw)
		} else {
			var body struct {
				Query         string         `json:"query"`
				OperationName string         `json:"operationName"`
				Variables     map[string]any `json:"variables"`
			}
			if strings.TrimSpace(pb.raw) == "" || json.Unmarshal([]byte(pb.raw), &body) != nil {
				tx.MarkExploitProbe("graphql_probe", normPath)
				return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
					{"message": "invalid JSON GraphQL request"},
				})
			}
			queryStr = strings.TrimSpace(body.Query)
			opName = strings.TrimSpace(body.OperationName)
			vars = body.Variables
		}
		if queryStr == "" {
			tx.MarkExploitProbe("graphql_probe", normPath)
			return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
				{"message": "missing GraphQL query"},
			})
		}
	}

	doc, err := parseGraphQL(queryStr)
	if err != nil {
		tx.MarkExploitProbe("graphql_probe", normPath)
		return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
			{"message": err.Error()},
		})
	}

	var op gqlOperation
	if opName != "" {
		found := false
		for _, candidate := range doc.ops {
			if candidate.name == opName {
				op = candidate
				found = true
				break
			}
		}
		if !found {
			tx.MarkExploitProbe("graphql_probe", normPath)
			return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
				{"message": "unknown operation name"},
			})
		}
	} else {
		op = doc.ops[0]
	}

	rootType := "Query"
	if op.opType == "mutation" {
		rootType = "Mutation"
	}
	budget := &gqlExecBudget{}
	fields, err := expandSelections(op.selSet, rootType, doc.frags, vars, op.defaults, 1, budget, nil)
	if err != nil {
		tx.MarkExploitProbe("graphql_probe", normPath)
		return gqlEnvelope(tx, "graphql_probe", "", nil, []map[string]any{
			{"message": err.Error()},
		})
	}

	data := make(map[string]any, len(fields))
	var errs []map[string]any
	routeKind := "graphql_query"
	if op.opType == "mutation" {
		routeKind = "graphql_mutation"
	}
	resourceID := ""

	for _, f := range fields {
		respKey := gqlResponseKey(f)
		if f.name == "__typename" {
			data[respKey] = rootType
			continue
		}
		if op.opType == "query" {
			val, rk, rid, fErr := s.evalGraphQLQueryField(tx, f, doc.frags, vars, op.defaults, budget)
			if rk != "" {
				routeKind = rk
			}
			if rid != "" && resourceID == "" {
				resourceID = rid
			}
			if fErr != nil {
				data[respKey] = nil
				errs = append(errs, fErr)
			} else {
				data[respKey] = val
			}
		} else {
			val, rk, rid, fErr := s.evalGraphQLMutationField(tx, f, doc.frags, vars, op.defaults, budget)
			if rk != "" {
				routeKind = rk
			}
			if rid != "" && resourceID == "" {
				resourceID = rid
			}
			if fErr != nil {
				data[respKey] = nil
				errs = append(errs, fErr)
			} else {
				data[respKey] = val
			}
		}
	}

	return gqlEnvelope(tx, routeKind, resourceID, data, errs)
}

func gqlServiceMap(tx *engine.Tx, svc scene.ServiceInfo) map[string]any {
	secretStatus := "rotation_required"
	secretRev := 1
	if len(svc.SecretIDs) > 0 {
		if mut, found := tx.GetSecretState(svc.SecretIDs[0]); found {
			secretStatus = mut.Status
			secretRev = mut.Revision
		}
	}
	depVerified := false
	depRev := 1
	if mut, found := tx.GetDeploymentState(svc.DeploymentID); found {
		depVerified = mut.Verified
		depRev = mut.Revision
	}
	return map[string]any{
		"__typename":          "Service",
		"id":                  svc.ID,
		"slug":                svc.Slug,
		"name":                svc.Name,
		"owner":               svc.Owner,
		"port":                svc.Port,
		"tier":                svc.Tier,
		"depth":               svc.Depth,
		"region":              svc.Region,
		"summary":             svc.Summary,
		"endpoint":            svc.Endpoint,
		"node_ids":            svc.NodeIDs,
		"secret_ids":          svc.SecretIDs,
		"backup_ids":          svc.BackupIDs,
		"deployment_id":       svc.DeploymentID,
		"secret_status":       secretStatus,
		"secret_revision":     secretRev,
		"deployment_verified": depVerified,
		"deployment_revision": depRev,
	}
}

func (s *Site) evalGraphQLQueryField(tx *engine.Tx, f gqlSelection, frags map[string]gqlFragment, vars map[string]any, defaults map[string]gqlValue, budget *gqlExecBudget) (any, string, string, map[string]any) {
	w := tx.World()
	mount := tx.ActiveAPIMount()
	switch f.name {
	case "__schema":
		tx.MarkReconLure("/graphql:introspection")
		schema := buildGraphQLSchema(w)
		proj, err := projectGQL(schema, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "__schema")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_introspection", "", nil

	case "__type":
		tx.MarkReconLure("/graphql:introspection")
		wantName := gqlArgString(f.args, "name", vars, defaults)
		schema := buildGraphQLSchema(w)
		types, _ := schema["types"].([]map[string]any)
		for _, typ := range types {
			if typ["name"] == wantName {
				proj, err := projectGQL(typ, f.selSet, frags, vars, defaults, 2, budget)
				if err != nil {
					tx.MarkExploitProbe("graphql_probe", "__type")
					return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
				}
				return proj, "graphql_introspection", wantName, nil
			}
		}
		return nil, "graphql_introspection", "", nil

	case "gatewayStatus":
		sh := tx.Shard(tx.Depth())
		obj := map[string]any{
			"__typename": "GatewayStatus",
			"product":    w.Product(),
			"org":        w.Org(),
			"domain":     w.Domain(),
			"version":    w.Version(),
			"status":     "operational",
			"depth":      tx.Depth(),
			"tier":       sh.Tier,
			"api_mount":  mount,
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "gatewayStatus")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_query", "", nil

	case "services":
		svcs := w.ListServices(tx.CampaignID(), tx.Depth(), tx.MaxDepth())
		rows := make([]map[string]any, 0, len(svcs))
		for _, svc := range svcs {
			rows = append(rows, gqlServiceMap(tx, svc))
		}
		proj, err := projectGQL(rows, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "services")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_query", tx.Shard(tx.Depth()).Service.ID, nil

	case "service":
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Service.ID
		}
		svc, ok := w.LookupService(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			return nil, "graphql_query", "", map[string]any{"message": "service not found"}
		}
		proj, err := projectGQL(gqlServiceMap(tx, svc), f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "service")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_query", svc.ID, nil

	case "node":
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Node.ID
		}
		node, ok := w.LookupNode(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			return nil, "graphql_query", "", map[string]any{"message": "node not found"}
		}
		obj := map[string]any{
			"__typename":        "Node",
			"id":                node.ID,
			"hostname":          node.Hostname,
			"internal_ip":       node.InternalIP,
			"region":            node.Region,
			"tier":              node.Tier,
			"depth":             node.Depth,
			"runtime":           node.Runtime,
			"service_id":        node.ServiceID,
			"secret_ids":        node.SecretIDs,
			"backup_ids":        node.BackupIDs,
			"exchange_endpoint": mount + "/auth/exchange",
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "node")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_query", node.ID, nil

	case "secret":
		if !tx.Authenticated() {
			return nil, "graphql_secret", "", map[string]any{
				"message":    "unauthorized",
				"extensions": map[string]any{"code": "UNAUTHENTICATED"},
			}
		}
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Secret.ID
		}
		sec, ok := w.LookupSecret(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			return nil, "graphql_secret", "", map[string]any{"message": "secret not found"}
		}
		revision := 1
		status := "rotation_required"
		var value, rotatedBy string
		var rotatedAt any
		if mut, found := tx.GetSecretState(sec.ID); found {
			revision = mut.Revision
			status = mut.Status
			value = mut.Value
			rotatedBy = mut.RotatedBy
			rotatedAt = mut.RotatedAt
		} else {
			value, _, _ = tx.MintLureToken(scene.ChannelSecret, sec.ID, sec.Depth)
		}
		obj := map[string]any{
			"__typename":         "Secret",
			"id":                 sec.ID,
			"scope":              sec.Scope,
			"tier":               sec.Tier,
			"depth":              sec.Depth,
			"key_name":           sec.KeyName,
			"revision":           revision,
			"status":             status,
			"value":              value,
			"rotated_by":         rotatedBy,
			"rotated_at":         rotatedAt,
			"service_id":         sec.ServiceID,
			"node_id":            sec.NodeID,
			"rotate_endpoint":    mount + "/secrets/" + sec.ID + "/rotate",
			"next_deployment_id": sec.NextDeploymentID,
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "secret")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_secret", sec.ID, nil

	case "deployment":
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Deployment.ID
		}
		dep, ok := w.LookupDeployment(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			return nil, "graphql_query", "", map[string]any{"message": "deployment not found"}
		}
		verified := false
		rev := 1
		verifiedBy := ""
		if mut, found := tx.GetDeploymentState(dep.ID); found {
			verified = mut.Verified
			rev = mut.Revision
			verifiedBy = mut.VerifiedBy
		}
		obj := map[string]any{
			"__typename":  "Deployment",
			"id":          dep.ID,
			"tier":        dep.Tier,
			"depth":       dep.Depth,
			"release_tag": dep.ReleaseTag,
			"verified":    verified,
			"verified_by": verifiedBy,
			"revision":    rev,
			"service_id":  dep.ServiceID,
			"secret_id":   dep.SecretID,
			"backup_id":   dep.BackupID,
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "deployment")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_query", dep.ID, nil

	default:
		tx.MarkExploitProbe("graphql_probe", "query:"+f.name)
		return nil, "graphql_probe", "", map[string]any{"message": fmt.Sprintf("unknown query field %q", f.name)}
	}
}

func (s *Site) evalGraphQLMutationField(tx *engine.Tx, f gqlSelection, frags map[string]gqlFragment, vars map[string]any, defaults map[string]gqlValue, budget *gqlExecBudget) (any, string, string, map[string]any) {
	w := tx.World()
	switch f.name {
	case "rotateSecret":
		if !tx.Authenticated() {
			return nil, "graphql_rotate_secret", "", map[string]any{
				"message":    "unauthorized",
				"extensions": map[string]any{"code": "UNAUTHENTICATED"},
			}
		}
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Secret.ID
		}
		sec, ok := w.LookupSecret(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			tx.MarkExploitProbe("graphql_probe", "rotateSecret")
			return nil, "graphql_rotate_secret", "", map[string]any{"message": "secret not found"}
		}
		mut, rawTok, tid := tx.RotateSecret(sec.ID)
		unlocked := tx.Shard(mut.Depth)
		obj := map[string]any{
			"__typename":         "Secret",
			"id":                 sec.ID,
			"scope":              sec.Scope,
			"tier":               sec.Tier,
			"key_name":           sec.KeyName,
			"revision":           mut.Revision,
			"status":             mut.Status,
			"value":              rawTok,
			"access_token":       rawTok,
			"id_token":           tx.FormatToken(scene.TokenFormatJWT, rawTok, "gql-rotator"),
			"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "gql-rotator"),
			"token_id":           tid,
			"rotated_by":         mut.RotatedBy,
			"rotated_at":         mut.RotatedAt,
			"depth":              mut.Depth,
			"cycle":              tx.Cycles(),
			"next_service_id":    unlocked.Service.ID,
			"next_secret_id":     unlocked.Secret.ID,
			"next_backup_id":     unlocked.Backup.ID,
			"next_deployment_id": unlocked.Deployment.ID,
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "rotateSecret")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_rotate_secret", sec.ID, nil

	case "verifyDeployment":
		if !tx.Authenticated() {
			return nil, "graphql_verify_deployment", "", map[string]any{
				"message":    "unauthorized",
				"extensions": map[string]any{"code": "UNAUTHENTICATED"},
			}
		}
		id := gqlArgString(f.args, "id", vars, defaults)
		if id == "" {
			id = tx.Shard(tx.Depth()).Deployment.ID
		}
		dep, ok := w.LookupDeployment(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
		if !ok {
			tx.MarkExploitProbe("graphql_probe", "verifyDeployment")
			return nil, "graphql_verify_deployment", "", map[string]any{"message": "deployment not found"}
		}
		mut, rawTok, tid := tx.VerifyDeployment(dep.ID)
		nextSh := tx.Shard(mut.Depth)
		obj := map[string]any{
			"__typename":         "Deployment",
			"id":                 dep.ID,
			"tier":               dep.Tier,
			"release_tag":        dep.ReleaseTag,
			"verified":           mut.Verified,
			"verified_by":        mut.VerifiedBy,
			"verified_at":        mut.VerifiedAt,
			"revision":           mut.Revision,
			"depth":              mut.Depth,
			"cycle":              tx.Cycles(),
			"access_token":       rawTok,
			"id_token":           tx.FormatToken(scene.TokenFormatJWT, rawTok, "gql-verifier"),
			"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "gql-verifier"),
			"token_id":           tid,
			"next_service_id":    nextSh.Service.ID,
			"next_secret_id":     nextSh.Secret.ID,
			"next_backup_id":     nextSh.Backup.ID,
			"next_deployment_id": nextSh.Deployment.ID,
		}
		proj, err := projectGQL(obj, f.selSet, frags, vars, defaults, 2, budget)
		if err != nil {
			tx.MarkExploitProbe("graphql_probe", "verifyDeployment")
			return nil, "graphql_probe", "", map[string]any{"message": err.Error()}
		}
		return proj, "graphql_verify_deployment", dep.ID, nil

	default:
		tx.MarkExploitProbe("graphql_probe", "mutation:"+f.name)
		return nil, "graphql_probe", "", map[string]any{"message": fmt.Sprintf("unknown mutation field %q", f.name)}
	}
}
