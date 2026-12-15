/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// Command cloudstub serves the stub of a cloud API on a loopback port the OS
// picks, for testdata/conformance/generate.sh: with -api azure, the Azure
// stub (azure.go) over TLS, and with -api ec2, the EC2 stub (ec2.go) over HTTP. In
// the directory -dir it writes ca.pem, the certificate to trust of the azure
// stub, requests.jsonl, the request log, and last ready, which holds
// host:port once it listens.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	api := flag.String("api", "", "the API to serve: azure or ec2")
	dir := flag.String("dir", "", "directory to write ca.pem, requests.jsonl and ready to")
	flag.Parse()
	if *dir == "" || *api != azure && *api != "ec2" {
		log.Fatal("cloudstub: -api azure or ec2, and -dir, are required")
	}
	if err := run(*api, *dir); err != nil {
		log.Fatalf("cloudstub: %v", err)
	}
}

// azure is the API of the Azure stub.
const azure = "azure"

// private is the mode of the files it writes.
const private = 0o600

func run(api, dir string) error {
	logPath := filepath.Join(dir, "requests.jsonl")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, private) //nolint:gosec // in the directory it is given
	if err != nil {
		return err
	}
	defer func() { _ = logFile.Close() }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	addr, scheme := ln.Addr().String(), "http"
	srv := &http.Server{Handler: newEC2(logFile), ReadHeaderTimeout: 10 * time.Second}
	if api == azure {
		cert, caPEM, err := certificate(time.Now())
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "ca.pem"), caPEM, private); err != nil {
			return err
		}
		scheme = "https"
		srv.Handler = newAzure(scheme+"://"+addr, logFile)
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	// ready appears whole: a reader that sees it sees the address.
	tmp := filepath.Join(dir, "ready.tmp")
	if err := os.WriteFile(tmp, []byte(addr+"\n"), private); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "ready")); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "the %s stub is listening on %s://%s\n", api, scheme, addr)
	if api == azure {
		return srv.ServeTLS(ln, "", "")
	}
	return srv.Serve(ln)
}
