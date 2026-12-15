/*
 * Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
 *
 * This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2024 Datadog, Inc.
 */

// The EC2 stub is a stand-in for the EC2 query API that data "aws_ami"
// reads while Terraform plans, so the conformance cases of that data source
// plan with the fake credentials of the other aws cases. It is test tooling:
// testdata/conformance/generate.sh runs it on loopback and names it to the
// aws provider by AWS_ENDPOINT_URL_EC2, for the cases that read an image.
//
// DescribeImages answers one image, of the zero account, whatever the
// owners and filters ask: a lookup that finds no image fails the plan. What
// the plan then shows of the arguments of the data source is what its
// configuration writes, which is what the cases prove. Every other action
// is refused with an EC2-style error and logged, so a case that needs more
// fails and names it.
package main

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
)

// amiID is the id of the one image the stub answers.
const amiID = "ami-00000000000000000"

// ownerID is the account that owns it.
const ownerID = "000000000000"

const (
	namespace = "http://ec2.amazonaws.com/doc/2016-11-15/"
	requestID = "00000000-0000-0000-0000-000000000000"
)

// ec2Request is a line of the request log.
type ec2Request struct {
	Method string `json:"method"`
	Action string `json:"action"`
	Status int    `json:"status"`
}

// ec2Server answers the EC2 query requests of the aws provider.
type ec2Server struct {
	mu  sync.Mutex
	log io.Writer
}

// New returns the stub, which writes a JSON line per request to log.
func newEC2(log io.Writer) *ec2Server { return &ec2Server{log: log} }

func (s *ec2Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	form, err := url.ParseQuery(string(body))
	action := ""
	if err == nil {
		action = form.Get("Action")
	}
	status, resp := http.StatusBadRequest, ec2Error("InvalidAction", fmt.Sprintf("ec2stub has no handler for %q", action))
	if r.Method == http.MethodPost && action == "DescribeImages" {
		status, resp = http.StatusOK, describeImages()
	}
	s.record(ec2Request{Method: r.Method, Action: action, Status: status})
	w.Header().Set("Content-Type", "text/xml;charset=UTF-8")
	w.WriteHeader(status)
	_, _ = w.Write(resp) //nolint:gosec // XML, to the aws provider of a plan on loopback
}

func (s *ec2Server) record(r ec2Request) {
	line, err := json.Marshal(r)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.log.Write(append(line, '\n'))
}

// image is the item of the images set of a DescribeImages response.
type image struct {
	ImageID        string `xml:"imageId"`
	ImageLocation  string `xml:"imageLocation"`
	ImageState     string `xml:"imageState"`
	ImageOwnerID   string `xml:"imageOwnerId"`
	CreationDate   string `xml:"creationDate"`
	IsPublic       bool   `xml:"isPublic"`
	Architecture   string `xml:"architecture"`
	ImageType      string `xml:"imageType"`
	Name           string `xml:"name"`
	RootDeviceType string `xml:"rootDeviceType"`
	RootDeviceName string `xml:"rootDeviceName"`
	Virtualization string `xml:"virtualizationType"`
	Hypervisor     string `xml:"hypervisor"`
}

type describeImagesResponse struct {
	XMLName   xml.Name `xml:"DescribeImagesResponse"`
	Xmlns     string   `xml:"xmlns,attr"`
	RequestID string   `xml:"requestId"`
	Images    []image  `xml:"imagesSet>item"`
}

func describeImages() []byte {
	return mustXML(describeImagesResponse{Xmlns: namespace, RequestID: requestID, Images: []image{{
		ImageID: amiID, ImageLocation: ownerID + "/ec2stub", ImageState: "available", ImageOwnerID: ownerID,
		CreationDate: "2024-01-01T00:00:00.000Z", Architecture: "x86_64", ImageType: "machine", Name: "ec2stub",
		RootDeviceType: "ebs", RootDeviceName: "/dev/xvda", Virtualization: "hvm", Hypervisor: "xen",
	}}})
}

type errorResponse struct {
	XMLName   xml.Name `xml:"Response"`
	Code      string   `xml:"Errors>Error>Code"`
	Message   string   `xml:"Errors>Error>Message"`
	RequestID string   `xml:"RequestID"`
}

func ec2Error(code, message string) []byte {
	return mustXML(errorResponse{Code: code, Message: message, RequestID: requestID})
}

func mustXML(v any) []byte {
	b, err := xml.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append([]byte(xml.Header), b...)
}
