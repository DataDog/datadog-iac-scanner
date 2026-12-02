/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/zclconf/go-cty/cty"
)

func TestRuntimeFunctionsReturnUnknownNonNullStrings(t *testing.T) {
	for name, args := range map[string][]cty.Value{
		"timestamp":     nil,
		"plantimestamp": nil,
		"uuid":          nil,
		"bcrypt":        {cty.StringVal("secret")},
	} {
		fn, ok := TerraformFuncs[name]
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		got, err := fn.Call(args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.IsKnown() || !got.Type().Equals(cty.String) {
			t.Fatalf("%s = %#v, want an unknown string", name, got)
		}
		// As in Terraform, the result is never null, so a null check is known.
		if isNull := got.Equals(cty.NullVal(cty.String)); !isNull.IsKnown() || isNull.True() {
			t.Fatalf("%s: comparison with null = %#v, want a known false", name, isNull)
		}
	}
	if _, err := TerraformFuncs["uuid"].Call([]cty.Value{cty.StringVal("extra")}); err == nil {
		t.Fatal("uuid accepts no argument, as in Terraform")
	}
}

func TestBcryptValidatesItsArguments(t *testing.T) {
	bcryptFn := TerraformFuncs["bcrypt"]
	for name, args := range map[string][]cty.Value{
		"with a cost":      {cty.StringVal("s"), cty.NumberIntVal(10)},
		"72-byte input":    {cty.StringVal(strings.Repeat("x", 72))},
		"cost below 4":     {cty.StringVal("s"), cty.NumberIntVal(1)},
		"maximum cost, 31": {cty.StringVal("s"), cty.NumberIntVal(31)},
	} {
		if _, err := bcryptFn.Call(args); err != nil {
			t.Fatalf("%s: %v, want it accepted as in Terraform", name, err)
		}
	}
	for name, args := range map[string][]cty.Value{
		"three arguments":         {cty.StringVal("s"), cty.NumberIntVal(10), cty.NumberIntVal(10)},
		"cost too high":           {cty.StringVal("s"), cty.NumberIntVal(32)},
		"fractional cost":         {cty.StringVal("s"), cty.NumberFloatVal(10.5)},
		"input too long":          {cty.StringVal(strings.Repeat("x", 73))},
		"multibyte over 72 bytes": {cty.StringVal(strings.Repeat("é", 37))},
	} {
		if _, err := bcryptFn.Call(args); err == nil {
			t.Fatalf("%s: want an error, as in Terraform", name)
		}
	}
}

func TestRsaDecryptIsDeterministic(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	sealed, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, []byte("cleartext"))
	if err != nil {
		t.Fatal(err)
	}
	decrypt := TerraformFuncs["rsadecrypt"]

	got, err := decrypt.Call([]cty.Value{cty.StringVal(base64.StdEncoding.EncodeToString(sealed)), cty.StringVal(pemKey)})
	if err != nil {
		t.Fatalf("rsadecrypt: %v", err)
	}
	if !got.RawEquals(cty.StringVal("cleartext")) {
		t.Fatalf("rsadecrypt = %#v, want the cleartext", got)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKCS8PrivateKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}))
	for name, args := range map[string][]cty.Value{
		"not base64":         {cty.StringVal("!"), cty.StringVal(pemKey)},
		"invalid key":        {cty.StringVal(base64.StdEncoding.EncodeToString(sealed)), cty.StringVal("invalid")},
		"non-RSA key":        {cty.StringVal(base64.StdEncoding.EncodeToString(sealed)), cty.StringVal(edPEM)},
		"invalid ciphertext": {cty.StringVal(base64.StdEncoding.EncodeToString([]byte("not a ciphertext"))), cty.StringVal(pemKey)},
		"one argument":       {cty.StringVal("only one")},
	} {
		if _, err := decrypt.Call(args); err == nil {
			t.Fatalf("%s: want an error, as in Terraform", name)
		}
	}
	unknown, err := decrypt.Call([]cty.Value{cty.UnknownVal(cty.String), cty.StringVal(pemKey)})
	if err != nil || unknown.IsKnown() {
		t.Fatalf("rsadecrypt with an unknown ciphertext = %#v, %v; want unknown", unknown, err)
	}
}
