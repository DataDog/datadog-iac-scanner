/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// The Azure stub is a stand-in for the Azure login, Resource Manager and
// Microsoft Graph endpoints that azurerm, azuread and azapi call to plan, so
// the conformance cases of those providers plan with no Azure account. It is
// test tooling: testdata/conformance/generate.sh runs it on loopback, with
// ARM_METADATA_HOSTNAME naming it to azurerm and azuread,
// ARM_ACTIVE_DIRECTORY_AUTHORITY_HOST and ARM_RESOURCE_MANAGER_ENDPOINT to
// azapi, and nothing else reachable.
//
// azurerm and azuread find every other endpoint in the cloud metadata it serves:
// login, Resource Manager and Graph are the stub, and the DNS suffixes and
// resource ids are those of the public cloud, so a value a provider derives
// from them is the one a real plan has. Its tokens are unsigned JWTs whose
// tenant, client and object ids are all zero: the providers read the claims of
// a token without verifying it. A read of a resource group, or of a resource
// in one, as data "azapi_resource" makes, gets the id, name and type its path
// gives. Whatever else is asked is refused with an ARM-style 404 and logged,
// so a case that needs more fails and names it.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

// zero is the id of the tenant, the client, the object and the subscription
// the stub answers for. A case reads it from data.azurerm_client_config.
const zero = "00000000-0000-0000-0000-000000000000"

const (
	name          = "azstub"
	graph         = "https://graph.windows.net/"
	maxBody       = 1 << 20
	serialBits    = 64
	tokenLifetime = 24 * 60 * 60
	certLifetime  = 24 * time.Hour
	aliasDoc      = "https://raw.githubusercontent.com/Azure/azure-rest-api-specs/master/" +
		"arm-compute/quickstart-templates/aliases.json"
)

// azureRequest is a line of the request log.
type azureRequest struct {
	Method string `json:"method"`
	URI    string `json:"uri"`
	Status int    `json:"status"`
	// Body is the request body, with the values of its secret form fields
	// replaced by "REDACTED".
	Body string `json:"body,omitempty"`
}

// azureServer answers the requests of azurerm, azuread and azapi at the base URL it is
// served from.
type azureServer struct {
	base string
	mu   sync.Mutex
	log  io.Writer
	now  func() time.Time
}

// New returns the stub served at base, such as https://127.0.0.1:41234, that
// writes a JSON line per request to log.
func newAzure(base string, log io.Writer) *azureServer {
	return &azureServer{base: base, log: log, now: time.Now}
}

var (
	reToken     = regexp.MustCompile(`^/[^/]+/oauth2/v2\.0/token$`)
	reSub       = regexp.MustCompile(`(?i)^/subscriptions/[^/]+$`)
	reProviders = regexp.MustCompile(`(?i)^/subscriptions/[^/]+/providers$`)
	reOpenID    = regexp.MustCompile(`^/([^/]+)/v2\.0/\.well-known/openid-configuration$`)
	reSecret    = regexp.MustCompile(`((?:^|&)(?:client_secret|client_assertion|assertion|password|refresh_token)=)[^&]*`)
)

func (s *azureServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	status, resp := s.handle(r, body)
	s.record(azureRequest{Method: r.Method, URI: r.URL.RequestURI(), Status: status,
		Body: reSecret.ReplaceAllString(string(body), "${1}REDACTED")})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(resp) //nolint:gosec // JSON, to the providers of a plan on loopback
}

func (s *azureServer) handle(r *http.Request, body []byte) (status int, resp []byte) {
	// A client that joins the Resource Manager endpoint, which ends in a
	// slash, to an absolute path asks for //metadata/endpoints.
	p := path.Clean(r.URL.Path)
	switch {
	case r.Method == http.MethodGet && p == "/metadata/endpoints":
		return http.StatusOK, s.metadata()
	case r.Method == http.MethodPost && reToken.MatchString(p):
		form, err := url.ParseQuery(string(body))
		if err != nil {
			return http.StatusBadRequest, armError("InvalidRequest", "the token request is not a form")
		}
		return http.StatusOK, s.token(audience(form.Get("scope")))
	case r.Method == http.MethodGet && reOpenID.MatchString(p):
		// azidentity, which azapi authenticates with, finds the token
		// endpoint of the tenant here.
		tenant := s.base + "/" + reOpenID.FindStringSubmatch(p)[1]
		return http.StatusOK, mustJSON(map[string]any{
			"issuer":                 tenant + "/v2.0",
			"authorization_endpoint": tenant + "/oauth2/v2.0/authorize",
			"token_endpoint":         tenant + "/oauth2/v2.0/token",
		})
	case r.Method == http.MethodGet && reSub.MatchString(p):
		return http.StatusOK, mustJSON(map[string]any{
			"id":                  "/subscriptions/" + zero,
			"subscriptionId":      zero,
			"tenantId":            zero,
			"displayName":         name,
			"state":               "Enabled",
			"authorizationSource": "RoleBased",
			"managedByTenants":    []any{},
			"tags":                map[string]any{},
			"subscriptionPolicies": map[string]any{
				"locationPlacementId": "Public_2014-09-01",
				"quotaId":             name,
				"spendingLimit":       "Off",
			},
		})
	case r.Method == http.MethodGet && reProviders.MatchString(p):
		// No resource provider is registered, nor needs to be: a plan
		// registers none.
		return http.StatusOK, []byte(`{"value":[]}`)
	case r.Method == http.MethodGet:
		// A data source that reads a resource, as data "azapi_resource"
		// does, gets one with the id, name and type its path gives.
		if name, typ, ok := resource(p); ok {
			return http.StatusOK, mustJSON(armResource{ID: p, Name: name, Type: typ})
		}
	}
	return http.StatusNotFound, armError("AzStubNotImplemented", fmt.Sprintf("azstub has no handler for %s %s", r.Method, p))
}

// armResource is the body of a resource read.
type armResource struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// resource is the name and type of the resource at the ARM path p: a resource
// group, /subscriptions/{s}/resourceGroups/{name}, or a resource of a
// provider in one, .../providers/{namespace}/{type}/{name}, of a nested type
// if more type and name pairs follow.
func resource(p string) (name, typ string, ok bool) {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	const group = 4
	if len(segs) < group || !strings.EqualFold(segs[0], "subscriptions") || !strings.EqualFold(segs[2], "resourceGroups") {
		return "", "", false
	}
	if len(segs) == group {
		return segs[3], "Microsoft.Resources/resourceGroups", segs[3] != ""
	}
	rest := segs[group:]
	if len(rest) < 4 || len(rest)%2 != 0 || !strings.EqualFold(rest[0], "providers") {
		return "", "", false
	}
	types := []string{rest[1]}
	for i := 2; i < len(rest); i += 2 {
		if strings.EqualFold(rest[i], "providers") || rest[i] == "" || rest[i+1] == "" {
			return "", "", false
		}
		types = append(types, rest[i])
	}
	return rest[len(rest)-1], strings.Join(types, "/"), true
}

// audience is the resource a token is asked for, the scope without its
// /.default suffix.
func audience(scope string) string {
	const suffix = ".default"
	if len(scope) > len(suffix) && scope[len(scope)-len(suffix):] == suffix {
		return scope[:len(scope)-len(suffix)]
	}
	return scope
}

func armError(code, message string) []byte {
	return mustJSON(map[string]any{"error": map[string]any{"code": code, "message": message}})
}

// metadata is the document of the public cloud (api-version 2022-09-01), with
// login, Resource Manager and Graph at the stub.
func (s *azureServer) metadata() []byte {
	return mustJSON(map[string]any{
		"name":   "AzureCloud",
		"portal": "https://portal.azure.com",
		"authentication": map[string]any{
			"loginEndpoint":    s.base,
			"audiences":        []string{"https://management.core.windows.net/", "https://management.azure.com/"},
			"tenant":           "common",
			"identityProvider": "AAD",
		},
		"media":         "https://rest.media.azure.net",
		"graphAudience": graph,
		"graph":         graph,
		"suffixes": map[string]any{
			"azureDataLakeStoreFileSystem":        "azuredatalakestore.net",
			"acrLoginServer":                      "azurecr.io",
			"sqlServerHostname":                   "database.windows.net",
			"azureDataLakeAnalyticsCatalogAndJob": "azuredatalakeanalytics.net",
			"keyVaultDns":                         "vault.azure.net",
			"storage":                             "core.windows.net",
			"azureFrontDoorEndpointSuffix":        "azurefd.net",
			"storageSyncEndpointSuffix":           "afs.azure.net",
			"mhsmDns":                             "managedhsm.azure.net",
			"mysqlServerEndpoint":                 "mysql.database.azure.com",
			"postgresqlServerEndpoint":            "postgres.database.azure.com",
			"mariadbServerEndpoint":               "mariadb.database.azure.com",
			"synapseAnalytics":                    "dev.azuresynapse.net",
			"attestationEndpoint":                 "attest.azure.net",
		},
		"batch":                                 "https://batch.core.windows.net/",
		"resourceManager":                       s.base + "/",
		"vmImageAliasDoc":                       aliasDoc,
		"activeDirectoryDataLake":               "https://datalake.azure.net/",
		"sqlManagement":                         "https://management.core.windows.net:8443/",
		"microsoftGraphResourceId":              s.base + "/",
		"appInsightsResourceId":                 "https://api.applicationinsights.io",
		"appInsightsTelemetryChannelResourceId": "https://dc.applicationinsights.azure.com/v2/track",
		"attestationResourceId":                 "https://attest.azure.net",
		"synapseAnalyticsResourceId":            "https://dev.azuresynapse.net",
		"logAnalyticsResourceId":                "https://api.loganalytics.io",
		"ossrDbmsResourceId":                    "https://ossrdbms-aad.database.windows.net",
	})
}

// token is a client-credentials token response for the audience aud.
func (s *azureServer) token(aud string) []byte {
	now := s.now().Unix()
	const lifetime = tokenLifetime
	return mustJSON(map[string]any{
		"token_type":     "Bearer",
		"expires_in":     lifetime,
		"ext_expires_in": lifetime,
		"expires_on":     fmt.Sprint(now + lifetime),
		"resource":       aud,
		"access_token":   jwt(aud, now, now+lifetime),
	})
}

// jwt is an unsigned token for aud, valid from nbf to exp, of the app whose
// tenant, client and object ids are zero.
func jwt(aud string, nbf, exp int64) string {
	issuer := "https://sts.windows.net/" + zero + "/"
	header := map[string]any{"typ": "jwt", "alg": "none"}
	claims := map[string]any{
		"aud":   aud,
		"iss":   issuer,
		"idp":   issuer,
		"iat":   nbf,
		"nbf":   nbf,
		"exp":   exp,
		"appid": zero,
		"idtyp": "app",
		"oid":   zero,
		"sub":   zero,
		"tid":   zero,
		"ver":   "1.0",
		"roles": []string{},
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(mustJSON(header)) + "." + enc.EncodeToString(mustJSON(claims)) + "."
}

func (s *azureServer) record(r azureRequest) {
	line := append(mustJSON(r), '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.log.Write(line)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// certificate is a self-signed certificate for 127.0.0.1, valid for a day,
// and its PEM, which a client trusts as its CA.
func certificate(now time.Time) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)}, //nolint:mnd // loopback
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
