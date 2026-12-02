/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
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
	if _, err := bcryptFn.Call([]cty.Value{cty.StringVal("s"), cty.NumberIntVal(10)}); err != nil {
		t.Fatalf("bcrypt with a cost: %v", err)
	}
	for name, args := range map[string][]cty.Value{
		"three arguments": {cty.StringVal("s"), cty.NumberIntVal(10), cty.NumberIntVal(10)},
		"cost too high":   {cty.StringVal("s"), cty.NumberIntVal(32)},
		"input too long":  {cty.StringVal(strings.Repeat("x", 73))},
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
	for name, args := range map[string][]cty.Value{
		"not base64":   {cty.StringVal("!"), cty.StringVal(pemKey)},
		"invalid key":  {cty.StringVal(base64.StdEncoding.EncodeToString(sealed)), cty.StringVal("invalid")},
		"one argument": {cty.StringVal("only one")},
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
