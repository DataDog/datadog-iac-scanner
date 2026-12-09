package helm

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"text/template/parse"
)

// The embedded private keys are public scanner placeholders that protect
// nothing. Never use them for deployment, authentication, or encryption.
// The placeholder certificates are valid from 2000 to 2100. Matching keys and
// chains let templates read or combine the same fields as Sprig certificates.
//
//go:embed deterministic_placeholders.pem
var placeholderPEM []byte

var placeholderMaterial = parsePlaceholderPEM(placeholderPEM)

func parsePlaceholderPEM(data []byte) map[string]string {
	material := make(map[string]string)
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		name := block.Headers["Scanner-Placeholder"]
		block.Headers = nil
		material[name] = string(pem.EncodeToMemory(block))
		data = rest
	}
	return material
}

func placeholderCert(cert, key string) string {
	return fmt.Sprintf("(buildCustomCert %q %q)",
		base64.StdEncoding.EncodeToString([]byte(placeholderMaterial[cert])),
		base64.StdEncoding.EncodeToString([]byte(placeholderMaterial[key])))
}

const (
	generatePrivateKey     = "genPrivateKey"
	generateCA             = "genCA"
	defaultCAKind          = "rsa2048"
	generateCAWithKey      = "genCAWithKey"
	generateSelfSignedCert = "genSelfSignedCert"
	generateSignedCert     = "genSignedCert"
)

func (r *templateRewriter) certificate(fn string, args []parse.Node) string {
	switch fn {
	case generatePrivateKey:
		return privateKey(args)
	case generateCA:
		if len(args) == 2 && certificateArguments(args, 1) {
			return evaluatedCertificate(args, placeholderCert("ca-"+defaultCAKind, "key-"+defaultCAKind))
		}
	case generateSelfSignedCert:
		if len(args) == 4 && certificateArguments(args, 3) {
			return evaluatedCertificate(args, placeholderCert("self-signed", "key-leaf"))
		}
	case generateCAWithKey:
		if len(args) == 3 && certificateArguments(args[:2], 1) {
			return r.certificateWithSigner(fn, args, false)
		}
	case generateSignedCert:
		if len(args) == 5 && certificateArguments(args[:4], 3) {
			return r.certificateWithSigner(fn, args, true)
		}
	}
	return ""
}

func privateKey(args []parse.Node) string {
	if len(args) != 1 {
		return ""
	}
	kind, ok := args[0].(*parse.StringNode)
	if !ok {
		return ""
	}
	switch kind.Text {
	case "":
		return fmt.Sprintf("%q", placeholderMaterial["key-rsa"])
	case "rsa", "ecdsa", "ed25519", "dsa":
		return fmt.Sprintf("%q", placeholderMaterial["key-"+kind.Text])
	default:
		return ""
	}
}

// Literal certificate durations must be positive integers. Field, variable,
// and parenthesised arguments are still evaluated by Helm in their own scope.
func certificateArguments(args []parse.Node, days int) bool {
	for i, arg := range args {
		switch arg.(type) {
		case *parse.PipeNode, *parse.FieldNode, *parse.VariableNode, *parse.ChainNode:
		case *parse.NumberNode:
			n, ok := integerLiteral(arg)
			if i != days || !ok || n <= 0 {
				return false
			}
		case *parse.StringNode:
			if i != 0 {
				return false
			}
		case *parse.NilNode:
			if i == 0 || i == days {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func evaluatedCertificate(args []parse.Node, cert string) string {
	var b strings.Builder
	b.WriteString("(index (list ")
	writeArguments(&b, args)
	fmt.Fprintf(&b, " %s) %d)", cert, len(args))
	return b.String()
}

func writeArguments(b *strings.Builder, args []parse.Node) {
	for i, arg := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		if pipe, ok := arg.(*parse.PipeNode); ok {
			fmt.Fprintf(b, "(%s)", pipe)
		} else {
			b.WriteString(arg.String())
		}
	}
}

func (r *templateRewriter) signerExpression(signer parse.Node, signed bool) string {
	switch value := signer.(type) {
	case *parse.FieldNode, *parse.VariableNode:
		return value.String()
	case *parse.PipeNode:
		if len(value.Cmds) != 1 || len(value.Decl) != 0 {
			return ""
		}
		call := value.Cmds[0]
		name := generatePrivateKey
		if signed {
			name = generateCA
		}
		if ident, ok := call.Args[0].(*parse.IdentifierNode); ok && ident.Ident == name {
			return r.certificate(name, call.Args[1:])
		}
	}
	return ""
}

// Only sign with a scanner-provided key or CA. Helm's lazy or/and built-ins
// keep chart-provided material on the original Sprig path.
func (r *templateRewriter) certificateWithSigner(fn string, args []parse.Node, signed bool) string {
	argument := r.signerExpression(args[len(args)-1], signed)
	if argument == "" {
		return ""
	}
	identity := argument
	if signed {
		identity += ".Cert"
	}
	var b strings.Builder
	b.WriteString("(or")
	for _, kind := range []string{defaultCAKind, "rsa", "ecdsa", "ed25519"} {
		if !signed && kind == defaultCAKind {
			continue
		}
		input, cert, key := "key-"+kind, "ca-"+kind, "key-"+kind
		if signed {
			input, cert, key = "ca-"+kind, "signed-"+kind, "key-leaf"
		}
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(placeholderMaterial[input])))
		fmt.Fprintf(&b, " (and (eq (sha256sum %s) %q) %s)", identity, hash,
			evaluatedCertificate(args[:len(args)-1], placeholderCert(cert, key)))
	}
	fmt.Fprintf(&b, " (%s ", fn)
	writeArguments(&b, args[:len(args)-1])
	fmt.Fprintf(&b, " %s))", argument)
	return b.String()
}
