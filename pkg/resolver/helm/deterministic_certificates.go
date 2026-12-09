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

func (r *templateRewriter) certificate(fn string, args []parse.Node) string {
	switch fn {
	case generatePrivateKey:
		if kind := privateKeyKind(args); kind != "" {
			return fmt.Sprintf("%q", placeholderMaterial["key-"+kind])
		}
	case generateCA:
		if len(args) == 2 && certificateArguments(args, 1) {
			key := "key-" + defaultCAKind
			validate := templateCall(generateCAWithKey, args, fmt.Sprintf("%q", placeholderMaterial[key]))
			return validatedCertificate(validate, "ca-"+defaultCAKind, key)
		}
	case generateSelfSignedCert:
		if len(args) == 4 && certificateArguments(args, 3) {
			const key = "key-leaf"
			validate := templateCall("genSelfSignedCertWithKey", args, fmt.Sprintf("%q", placeholderMaterial[key]))
			return validatedCertificate(validate, "self-signed", key)
		}
	case generateCAWithKey:
		if len(args) == 3 && certificateArguments(args[:2], 1) {
			return r.certificateWithSigner(fn, args)
		}
	case generateSignedCert:
		if len(args) == 5 && certificateArguments(args[:4], 3) {
			return r.certificateWithSigner(fn, args)
		}
	}
	return ""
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
func validatedCertificate(validate, cert, key string) string {
	return fmt.Sprintf("(index (list %s %s) 1)", validate, placeholderCert(cert, key))
}

func templateCall(fn string, args []parse.Node, tail ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "(%s ", fn)
	writeArguments(&b, args)
	for _, value := range tail {
		b.WriteByte(' ')
		b.WriteString(value)
	}
	b.WriteByte(')')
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

// Only sign with a scanner-provided key or CA. Helm's lazy or/and built-ins
// keep chart-provided material on the original Sprig path.
func (r *templateRewriter) certificateWithSigner(fn string, args []parse.Node) string {
	signer := args[len(args)-1]
	prefix := args[:len(args)-1]
	signed := fn == generateSignedCert
	switch arg := signer.(type) {
	case *parse.PipeNode:
		if len(arg.Cmds) == 1 && len(arg.Decl) == 0 {
			kind := r.signers[arg.Cmds[0].Position()]
			// The inline signer is evaluated once by the validation call.
			if kind != "" && kind != dsaKeyKind {
				return signerCertificate(prefix, fmt.Sprintf("(%s)", arg), kind, signed)
			}
		}
	case *parse.FieldNode, *parse.VariableNode:
		return matchSigner(fn, prefix, signer.String(), signed)
	}
	return ""
}

func signerCertificate(args []parse.Node, signer, kind string, signed bool) string {
	if signed {
		const key = "key-leaf"
		validate := templateCall("genSignedCertWithKey", args, signer, fmt.Sprintf("%q", placeholderMaterial[key]))
		return validatedCertificate(validate, "signed-"+kind, key)
	}
	validate := templateCall(generateCAWithKey, args, signer)
	return validatedCertificate(validate, "ca-"+kind, "key-"+kind)
}

func matchSigner(fn string, args []parse.Node, signer string, signed bool) string {
	identity, keyPrefix := signer, "key-"
	if signed {
		identity, keyPrefix = signer+".Cert", "ca-"
	}
	var b strings.Builder
	b.WriteString("(or")
	for _, kind := range []string{defaultCAKind, rsaKeyKind, "ecdsa", "ed25519"} {
		if !signed && kind == defaultCAKind {
			continue
		}
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(placeholderMaterial[keyPrefix+kind])))
		fmt.Fprintf(&b, " (and (eq (sha256sum %s) %q) %s)", identity, hash, signerCertificate(args, signer, kind, signed))
	}
	fmt.Fprintf(&b, " %s)", templateCall(fn, args, signer))
	return b.String()
}
