package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/serozr/dnsvet/internal/cli"
	"github.com/serozr/dnsvet/internal/dnsclient"
)

func run(args []string, stdout, stderr io.Writer) int {
	return cli.Run(args, stdout, stderr)
}

type queryOptions struct {
	server    string
	qtype     uint16
	timeout   time.Duration
	domain    string
	transport dnsclient.Transport
	json      bool
	dnssec    bool
}

func parseQueryOptions(args []string) (queryOptions, error) {
	opts, err := cli.ParseQueryOptions(args)
	return queryOptions{
		server:    opts.Server,
		qtype:     opts.Qtype,
		timeout:   opts.Timeout,
		domain:    opts.Domain,
		transport: opts.Transport,
		json:      opts.JSON,
		dnssec:    opts.DNSSEC,
	}, err
}

func formatAnswer(record dns.RR) string {
	return cli.FormatAnswer(record)
}

type queryJSONOutput struct {
	SchemaVersion   string   `json:"schema_version"`
	Transport       string   `json:"transport,omitempty"`
	Resolver        string   `json:"resolver"`
	Question        string   `json:"question"`
	Type            string   `json:"type"`
	Response        string   `json:"response"`
	RCode           int      `json:"rcode"`
	Elapsed         string   `json:"elapsed"`
	ElapsedMS       float64  `json:"elapsed_ms"`
	Answers         []string `json:"answers"`
	DNSSECRequested bool     `json:"dnssec_requested"`
	Authenticated   bool     `json:"authenticated_data"`
	LocalValidation string   `json:"local_validation,omitempty"`
}

type queryJSONError struct {
	SchemaVersion string          `json:"schema_version"`
	Error         queryJSONDetail `json:"error"`
}

type queryJSONDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func TestRunHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"help"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Usage:") {
		t.Fatalf("help output does not contain Usage: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "dnsvet dev") {
		t.Fatalf("version output missing application version: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Platform:") {
		t.Fatalf("version output missing platform: %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestRunUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"not-a-command"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run() exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "unknown command") {
		t.Fatalf("error output missing unknown command message: %q", stderr.String())
	}
}

func TestParseQueryOptions(t *testing.T) {
	options, err := parseQueryOptions([]string{"example.com", "--server", "9.9.9.9", "--type=AAAA", "--timeout", "1500ms"})
	if err != nil {
		t.Fatalf("parseQueryOptions() error = %v", err)
	}
	if options.domain != "example.com" || options.server != "9.9.9.9" || options.qtype != dns.TypeAAAA || options.timeout != 1500*time.Millisecond {
		t.Fatalf("unexpected parsed options: %+v", options)
	}
}

func TestParseQueryOptionsDefaults(t *testing.T) {
	options, err := parseQueryOptions([]string{"example.com"})
	if err != nil {
		t.Fatalf("parseQueryOptions() error = %v", err)
	}
	if options.server != "1.1.1.1" || options.qtype != dns.TypeA || options.timeout != 3*time.Second {
		t.Fatalf("unexpected defaults: %+v", options)
	}
}

func TestParseQueryOptionsRejectsInvalidArguments(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{name: "missing domain", args: []string{"--server", "1.1.1.1"}},
		{name: "multiple domains", args: []string{"example.com", "example.org"}},
		{name: "missing server value", args: []string{"example.com", "--server"}},
		{name: "unknown option", args: []string{"example.com", "--unknown"}},
		{name: "unknown record type", args: []string{"example.com", "--type", "INVALID"}},
		{name: "zone transfer type is not allowed", args: []string{"example.com", "--type", "AXFR"}},
		{name: "invalid timeout", args: []string{"example.com", "--timeout", "0s"}},
		{name: "json flag rejects value", args: []string{"example.com", "--json=true"}},
		{name: "dnssec flag rejects value", args: []string{"example.com", "--dnssec=true"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseQueryOptions(test.args); err == nil {
				t.Fatal("parseQueryOptions() error = nil, want validation error")
			}
		})
	}
}

func TestFormatAnswer(t *testing.T) {
	rr, err := dns.NewRR("example.test. 60 IN A 192.0.2.25")
	if err != nil {
		t.Fatalf("dns.NewRR() error = %v", err)
	}
	got := formatAnswer(rr)
	for _, expected := range []string{"example.test.", "60", "A", "192.0.2.25"} {
		if !strings.Contains(got, expected) {
			t.Errorf("formatAnswer() = %q, want it to contain %q", got, expected)
		}
	}
}

func TestRunQueryHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "--help"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Usage: dnsvet query") {
		t.Fatalf("query help output = %q, want usage", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestRunQueryPrintsDNSAnswer(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DNS test server: %v", err)
	}
	defer packetConn.Close()
	answer, err := dns.NewRR("example.test. 60 IN A 192.0.2.25")
	if err != nil {
		t.Fatalf("create test answer: %v", err)
	}
	server := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			response.Answer = append(response.Answer, answer)
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "example.test", "--server", packetConn.LocalAddr().String()}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0; stderr = %q", code, stderr.String())
	}
	for _, expected := range []string{"Resolver: " + packetConn.LocalAddr().String(), "example.test. A", "NOERROR", "Elapsed:", "192.0.2.25"} {
		if !strings.Contains(stdout.String(), expected) {
			t.Fatalf("query output %q does not contain %q", stdout.String(), expected)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestRunQueryReportsDNSClientErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "", "--server", "127.0.0.1:1"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run() exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "DNS query failed") {
		t.Fatalf("error output = %q, want DNS query failure", stderr.String())
	}
}

func TestParseQueryOptionsRejectsTimeoutOverOneMinute(t *testing.T) {
	if _, err := parseQueryOptions([]string{"example.com", "--timeout", "61s"}); err == nil {
		t.Fatal("parseQueryOptions() error = nil, want timeout upper-bound error")
	}
	if _, err := parseQueryOptions([]string{"example.com", "--timeout", "60s"}); err != nil {
		t.Fatalf("parseQueryOptions() with 60s error = %v, want nil", err)
	}
}

func TestRunQueryDNSSECJSONMetadata(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DNS test server: %v", err)
	}
	defer packetConn.Close()
	server := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
			if opt := request.IsEdns0(); opt == nil || !opt.Do() {
				t.Error("DNSSEC query did not set EDNS DO bit")
			}
			response := new(dns.Msg)
			response.SetReply(request)
			response.AuthenticatedData = true
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "example.test", "--server", packetConn.LocalAddr().String(), "--dnssec", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d; stderr = %q", code, stderr.String())
	}
	var output queryJSONOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !output.DNSSECRequested || !output.Authenticated {
		t.Fatalf("missing DNSSEC metadata: %+v", output)
	}
	if output.LocalValidation != "not_performed" {
		t.Fatalf("local validation status = %q, want not_performed", output.LocalValidation)
	}
}

func TestRunQueryJSONOutput(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DNS test server: %v", err)
	}
	defer packetConn.Close()
	answer, err := dns.NewRR("example.test. 60 IN A 192.0.2.25")
	if err != nil {
		t.Fatalf("create test answer: %v", err)
	}
	server := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			response.Answer = append(response.Answer, answer)
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "example.test", "--server", packetConn.LocalAddr().String(), "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d, want 0; stderr = %q", code, stderr.String())
	}
	var output queryJSONOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatalf("JSON output is invalid: %v; output = %q", err, stdout.String())
	}
	if output.Question != "example.test." || output.Type != "A" || output.Response != "NOERROR" || output.RCode != dns.RcodeSuccess {
		t.Fatalf("unexpected JSON response metadata: %+v", output)
	}
	if len(output.Answers) != 1 || !strings.Contains(output.Answers[0], "192.0.2.25") {
		t.Fatalf("unexpected JSON answers: %+v", output.Answers)
	}
	if output.Elapsed == "" || output.Resolver == "" {
		t.Fatalf("JSON output is missing resolver or elapsed time: %+v", output)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
}

func TestRunQueryJSONErrorsAreStructured(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "example.test", "--json", "--timeout", "0s"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run() exit code = %d, want 2", code)
	}
	var output queryJSONError
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatalf("invalid JSON error response: %v; output=%q", err, stdout.String())
	}
	if output.SchemaVersion != "1" || output.Error.Code != "invalid_arguments" || output.Error.Message == "" {
		t.Fatalf("unexpected JSON error: %+v", output)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestRunValidateHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", "--help"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run validate --help code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Usage: dnsvet validate") {
		t.Fatalf("unexpected validate help: %s", stdout.String())
	}
}

func TestRunValidateRejectsInvalidArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run validate missing domain code = %d, want 2", code)
	}
}

func TestRunQueryTransportOptions(t *testing.T) {
	options, err := parseQueryOptions([]string{"example.com", "--transport", "tls"})
	if err != nil {
		t.Fatalf("parseQueryOptions() error = %v", err)
	}
	if options.transport != "tls" {
		t.Fatalf("expected transport tls, got %s", options.transport)
	}

	_, err = parseQueryOptions([]string{"example.com", "--transport", "unknown"})
	if err == nil {
		t.Fatal("expected error for unknown transport, got nil")
	}
}

func TestRunQueryJSONNormalizesIDNAQuestionAndReportsElapsedMS(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for DNS test server: %v", err)
	}
	defer packetConn.Close()
	server := &dns.Server{
		PacketConn: packetConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
			response := new(dns.Msg)
			response.SetReply(request)
			_ = w.WriteMsg(response)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()

	var stdout, stderr bytes.Buffer
	code := run([]string{"query", "bücher.example", "--server", packetConn.LocalAddr().String(), "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d; stderr=%q", code, stderr.String())
	}
	var output queryJSONOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if output.SchemaVersion != "1" || output.Question != "xn--bcher-kva.example." {
		t.Fatalf("unexpected schema/question: %+v", output)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestRunDiscover(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"discover"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run discover code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "Discovered DNS Resolvers:") {
		t.Fatalf("discover output missing header: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"discover", "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run discover --json code = %d, want 0", code)
	}
	var output struct {
		SchemaVersion string   `json:"schema_version"`
		Source        string   `json:"source"`
		Servers       []string `json:"servers"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		t.Fatalf("invalid json from discover: %v", err)
	}
	if output.SchemaVersion != "1" {
		t.Fatalf("schema_version = %q, want 1", output.SchemaVersion)
	}
}

func TestRunCompareCLI(t *testing.T) {
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("192.0.2.1"),
		})
		_ = w.WriteMsg(msg)
	})

	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc1: %v", err)
	}
	defer pc1.Close()
	srv1 := &dns.Server{PacketConn: pc1, Handler: handler}
	go func() { _ = srv1.ActivateAndServe() }()
	defer srv1.Shutdown()

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc2: %v", err)
	}
	defer pc2.Close()
	srv2 := &dns.Server{PacketConn: pc2, Handler: handler}
	go func() { _ = srv2.ActivateAndServe() }()
	defer srv2.Shutdown()

	addr1 := pc1.LocalAddr().String()
	addr2 := pc2.LocalAddr().String()

	var stdout, stderr bytes.Buffer
	code := run([]string{"compare", "example.test", "--servers", addr1 + "," + addr2}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run compare code = %d, want 0; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CONSISTENT") {
		t.Fatalf("compare output missing CONSISTENT: %s", stdout.String())
	}

	// Inconsistent test
	pc3, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc3: %v", err)
	}
	defer pc3.Close()
	srv3 := &dns.Server{
		PacketConn: pc3,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv3.ActivateAndServe() }()
	defer srv3.Shutdown()

	addr3 := pc3.LocalAddr().String()
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"compare", "example.test", "--servers", addr1 + "," + addr3}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("run compare inconsistent code = %d, want 3", code)
	}
	if !strings.Contains(stdout.String(), "INCONSISTENT") {
		t.Fatalf("compare output missing INCONSISTENT: %s", stdout.String())
	}
}

func TestRunBenchCLI(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc: %v", err)
	}
	defer pc.Close()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP("192.0.2.1"),
			})
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	addr := pc.LocalAddr().String()
	var stdout, stderr bytes.Buffer
	code := run([]string{"bench", "example.test", "--server", addr, "--count", "2"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run bench code = %d, want 0; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Successes: 2/2") {
		t.Fatalf("bench output missing successes: %s", stdout.String())
	}
}

func TestRunLeakCLI(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc: %v", err)
	}
	defer pc.Close()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	addr := pc.LocalAddr().String()
	var stdout, stderr bytes.Buffer
	code := run([]string{"leak", "--server", addr}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run leak code = %d, want 0; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "NO REWRITING DETECTED") {
		t.Fatalf("leak output missing expected result: %s", stdout.String())
	}
}

func TestRunCompareGeoDNSCLI(t *testing.T) {
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc1: %v", err)
	}
	defer pc1.Close()
	srv1 := &dns.Server{
		PacketConn: pc1,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			})
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv1.ActivateAndServe() }()
	defer srv1.Shutdown()

	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc2: %v", err)
	}
	defer pc2.Close()
	srv2 := &dns.Server{
		PacketConn: pc2,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
				A:   net.ParseIP("198.51.100.1"),
			})
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv2.ActivateAndServe() }()
	defer srv2.Shutdown()

	addr1 := pc1.LocalAddr().String()
	addr2 := pc2.LocalAddr().String()

	// Default without --strict: GeoDNS heuristic -> exit 0
	var stdout, stderr bytes.Buffer
	code := run([]string{"compare", "cdn.example.test", "--servers", addr1 + "," + addr2}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run compare GeoDNS default code = %d, want 0; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "LIKELY GEO-DNS") {
		t.Fatalf("expected GeoDNS output, got: %s", stdout.String())
	}

	// Strict mode with --strict: exact set required -> exit 3
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"compare", "cdn.example.test", "--servers", addr1 + "," + addr2, "--strict"}, &stdout, &stderr)
	if code != 3 {
		t.Fatalf("run compare GeoDNS --strict code = %d, want 3", code)
	}
	if !strings.Contains(stdout.String(), "INCONSISTENT") {
		t.Fatalf("expected INCONSISTENT output with --strict, got: %s", stdout.String())
	}
}

func TestRunInputHardening(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Timeout > 60s rejected across compare, bench, leak
	if code := run([]string{"compare", "example.test", "--timeout", "65s"}, &stdout, &stderr); code != 2 {
		t.Fatalf("compare timeout > 60s exit code = %d, want 2", code)
	}
	if code := run([]string{"bench", "example.test", "--timeout", "65s"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bench timeout > 60s exit code = %d, want 2", code)
	}
	if code := run([]string{"leak", "--timeout", "65s"}, &stdout, &stderr); code != 2 {
		t.Fatalf("leak timeout > 60s exit code = %d, want 2", code)
	}

	// Unsupported record types rejected in compare and bench
	if code := run([]string{"compare", "example.test", "--type", "AXFR"}, &stdout, &stderr); code != 2 {
		t.Fatalf("compare type AXFR exit code = %d, want 2", code)
	}
	if code := run([]string{"bench", "example.test", "--type", "UNKNOWN"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bench type UNKNOWN exit code = %d, want 2", code)
	}

	// Empty / invalid server addresses rejected
	if code := run([]string{"compare", "example.test", "--servers", ""}, &stdout, &stderr); code != 2 {
		t.Fatalf("compare empty servers exit code = %d, want 2", code)
	}
	if code := run([]string{"bench", "example.test", "--server", ""}, &stdout, &stderr); code != 2 {
		t.Fatalf("bench empty server exit code = %d, want 2", code)
	}
	if code := run([]string{"leak", "--server", ""}, &stdout, &stderr); code != 2 {
		t.Fatalf("leak empty server exit code = %d, want 2", code)
	}
}

func TestRunValidateExitCodes(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Exit code 2: Usage error / missing domain
	code := run([]string{"validate"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("run validate with no domain exit code = %d, want 2", code)
	}

	// Exit code 1: Unreachable server
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "example.test", "--server", "127.0.0.1:1", "--timeout", "100ms"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run validate unreachable server exit code = %d, want 1", code)
	}

	// Exit code 5: Bogus (server returns unsigned answers with missing/tampered trust anchor keys)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pc: %v", err)
	}
	defer pc.Close()
	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			if r.Question[0].Qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("192.0.2.1"),
				})
			}
			_ = w.WriteMsg(msg)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "example.test", "--server", pc.LocalAddr().String(), "--timeout", "500ms"}, &stdout, &stderr)
	if code != 5 {
		t.Fatalf("run validate bogus exit code = %d, want 5 (Bogus); stdout: %s, stderr: %s", code, stdout.String(), stderr.String())
	}

	// Verify that unauthenticated/bogus answers are NOT printed as validated in JSON output
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"validate", "example.test", "--server", pc.LocalAddr().String(), "--timeout", "500ms", "--json"}, &stdout, &stderr)
	if code != 5 {
		t.Fatalf("run validate bogus json exit code = %d, want 5", code)
	}
	var jsonOut map[string]interface{}
	if err := json.Unmarshal(stdout.Bytes(), &jsonOut); err != nil {
		t.Fatalf("unmarshal validate json: %v", err)
	}
	if ans, ok := jsonOut["answers"]; ok && ans != nil {
		t.Fatalf("expected answers to be omitted for unvalidated/bogus response, got %v", ans)
	}
}
