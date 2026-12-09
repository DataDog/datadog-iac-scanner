package helm

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strconv"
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

type placeholderTemplate struct {
	quoted, encoded, hash string
}

var placeholderTemplates = func() map[string]placeholderTemplate {
	material := make(map[string]placeholderTemplate, len(placeholderMaterial))
	for name, pem := range placeholderMaterial {
		material[name] = placeholderTemplate{
			quoted:  strconv.Quote(pem),
			encoded: base64.StdEncoding.EncodeToString([]byte(pem)),
			hash:    fmt.Sprintf("%x", sha256.Sum256([]byte(pem))),
		}
	}
	return material
}()

const (
	generatePrivateKey     = "genPrivateKey"
	generateCA             = "genCA"
	defaultCAKind          = "rsa2048"
	rsaKeyKind             = "rsa"
	dsaKeyKind             = "dsa"
	generateCAWithKey      = "genCAWithKey"
	generateSelfSignedCert = "genSelfSignedCert"
	generateSignedCert     = "genSignedCert"
)

func isCertificateFunction(fn string) bool {
	switch fn {
	case generatePrivateKey, generateCA, generateSelfSignedCert, generateCAWithKey, generateSignedCert:
		return true
	default:
		return false
	}
}

// scannerSignerKind returns the exact key or CA kind produced by a rewritten
// command that can be used as an inline signer.
func scannerSignerKind(fn string, args []parse.Node) string {
	switch fn {
	case generateCA:
		return defaultCAKind
	case generatePrivateKey:
		return privateKeyKind(args)
	default:
		return ""
	}
}

func privateKeyKind(args []parse.Node) string {
	if len(args) != 1 {
		return ""
	}
	kind, ok := args[0].(*parse.StringNode)
	if !ok {
		return ""
	}
	switch kind.Text {
	case "":
		return rsaKeyKind
	case rsaKeyKind, "ecdsa", "ed25519", dsaKeyKind:
		return kind.Text
	default:
		return ""
	}
}

func (r *templateRewriter) certificate(fn string, args []parse.Node, limit int) string {
	expr := templateExpression{remaining: limit}
	switch fn {
	case generatePrivateKey:
		if kind := privateKeyKind(args); kind != "" {
			expr.write(placeholderTemplates["key-"+kind].quoted)
		}
	case generateCA:
		if len(args) == 2 && certificateArguments(args, 1) {
			key := "key-" + defaultCAKind
			expr.validatedCertificate("ca-"+defaultCAKind, key, generateCAWithKey, args, placeholderKey(key))
		}
	case generateSelfSignedCert:
		if len(args) == 4 && certificateArguments(args, 3) {
			const key = "key-leaf"
			expr.validatedCertificate("self-signed", key, "genSelfSignedCertWithKey", args, placeholderKey(key))
		}
	case generateCAWithKey:
		if len(args) == 3 && certificateArguments(args[:2], 1) {
			r.certificateWithSigner(&expr, fn, args)
		}
	case generateSignedCert:
		if len(args) == 5 && certificateArguments(args[:4], 3) {
			r.certificateWithSigner(&expr, fn, args)
		}
	}
	return expr.result()
}

func placeholderKey(key string) *parse.IdentifierNode {
	return parse.NewIdentifier(placeholderTemplates[key].quoted)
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

// Use Sprig to check argument types, SANs, and key validity. Its with-key
// variants perform the same validation without creating a fresh private key.
// Discard the generated certificate so wall time and serials stay out of scans.
func (e *templateExpression) validatedCertificate(cert, key, validation string, args []parse.Node, extra ...parse.Node) {
	e.write("(index (list ")
	e.call(validation, args, extra...)
	e.write(` (buildCustomCert "`, placeholderTemplates[cert].encoded, `" "`, placeholderTemplates[key].encoded, `")) 1)`)
}

// Only sign with a scanner-provided key or CA. Helm's lazy or/and built-ins
// keep chart-provided material on the original Sprig path.
func (r *templateRewriter) certificateWithSigner(expr *templateExpression, fn string, args []parse.Node) {
	signer := args[len(args)-1]
	prefix := args[:len(args)-1]
	signed := fn == generateSignedCert
	switch arg := signer.(type) {
	case *parse.PipeNode:
		if len(arg.Cmds) == 1 && len(arg.Decl) == 0 {
			kind := r.signers[arg.Cmds[0].Position()]
			// The inline signer is evaluated once by the validation call.
			if kind != "" && kind != dsaKeyKind {
				expr.signerCertificate(prefix, arg, kind, signed)
			}
		}
	case *parse.FieldNode, *parse.VariableNode:
		expr.matchSigner(fn, prefix, signer, signed)
	}
}

func (e *templateExpression) signerCertificate(args []parse.Node, signer parse.Node, kind string, signed bool) {
	if signed {
		const key = "key-leaf"
		e.validatedCertificate("signed-"+kind, key, "genSignedCertWithKey", args, signer, placeholderKey(key))
		return
	}
	e.validatedCertificate("ca-"+kind, "key-"+kind, generateCAWithKey, args, signer)
}

func (e *templateExpression) matchSigner(fn string, args []parse.Node, signer parse.Node, signed bool) {
	keyPrefix, field := "key-", ""
	if signed {
		keyPrefix, field = "ca-", ".Cert"
	}
	e.write("(or")
	for _, kind := range []string{defaultCAKind, rsaKeyKind, "ecdsa", "ed25519"} {
		if !signed && kind == defaultCAKind {
			continue
		}
		e.write(" (and (eq (sha256sum ")
		e.argument(signer)
		e.write(field, `) "`, placeholderTemplates[keyPrefix+kind].hash, `") `)
		e.signerCertificate(args, signer, kind, signed)
		e.write(")")
		if e.exhausted {
			return
		}
	}
	e.write(" ")
	e.call(fn, args, signer)
	e.write(")")
}
