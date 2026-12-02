/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */
package functions

import (
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/gocty"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

// runtimeFuncs are Terraform functions missing from the standard table. The
// time and randomness ones give unknown, never-null strings; rsadecrypt is
// deterministic and decrypts when its arguments are known.
var runtimeFuncs = map[string]function.Function{
	"timestamp":     unknownStringFunc(),
	"plantimestamp": unknownStringFunc(),
	"uuid":          unknownStringFunc(),
	"bcrypt":        BcryptFunc,
	"rsadecrypt":    RsaDecryptFunc,
}

// bcryptMaxInput is the longest input bcrypt hashes, in bytes.
const bcryptMaxInput = 72

func refineNotNull(b *cty.RefinementBuilder) *cty.RefinementBuilder { return b.NotNull() }

func unknownStringFunc() function.Function {
	return function.New(&function.Spec{
		Type:         function.StaticReturnType(cty.String),
		RefineResult: refineNotNull,
		Impl: func([]cty.Value, cty.Type) (cty.Value, error) {
			return cty.UnknownVal(cty.String), nil
		},
	})
}

// BcryptFunc validates its arguments as Terraform does; the hash has a random
// salt, so the result is unknown.
var BcryptFunc = function.New(&function.Spec{
	Params:       []function.Parameter{{Name: "str", Type: cty.String}},
	VarParam:     &function.Parameter{Name: "cost", Type: cty.Number},
	Type:         function.StaticReturnType(cty.String),
	RefineResult: refineNotNull,
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		if len(args) > 2 {
			return cty.NilVal, errors.New("bcrypt() takes no more than two arguments")
		}
		if len(args) == 2 {
			var cost int
			if err := gocty.FromCtyValue(args[1], &cost); err != nil {
				return cty.NilVal, function.NewArgError(1, err)
			}
			if cost > bcrypt.MaxCost {
				return cty.NilVal, function.NewArgErrorf(1, "cost must be at most %d", bcrypt.MaxCost)
			}
		}
		if len(args[0].AsString()) > bcryptMaxInput {
			return cty.NilVal, function.NewArgError(0, bcrypt.ErrPasswordTooLong)
		}
		return cty.UnknownVal(cty.String), nil
	},
})

// RsaDecryptFunc decrypts as Terraform does: it is deterministic, so known
// arguments give the cleartext or an error.
var RsaDecryptFunc = function.New(&function.Spec{
	Params: []function.Parameter{
		{Name: "ciphertext", Type: cty.String},
		{Name: "privatekey", Type: cty.String},
	},
	Type:         function.StaticReturnType(cty.String),
	RefineResult: refineNotNull,
	Impl: func(args []cty.Value, _ cty.Type) (cty.Value, error) {
		ciphertext, err := base64.StdEncoding.DecodeString(args[0].AsString())
		if err != nil {
			return cty.NilVal, function.NewArgErrorf(0, "cipher text must be base64-encoded: %v", err)
		}
		raw, err := ssh.ParseRawPrivateKey([]byte(args[1].AsString()))
		if err != nil {
			return cty.NilVal, function.NewArgErrorf(1, "invalid private key: %v", err)
		}
		key, ok := raw.(*rsa.PrivateKey)
		if !ok {
			return cty.NilVal, function.NewArgErrorf(1, "invalid private key type %T", raw)
		}
		out, err := rsa.DecryptPKCS1v15(nil, key, ciphertext)
		if err != nil {
			return cty.NilVal, fmt.Errorf("failed to decrypt: %w", err)
		}
		return cty.StringVal(string(out)), nil
	},
})
