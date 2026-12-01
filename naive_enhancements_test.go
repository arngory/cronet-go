package cronet

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"reflect"
	"testing"

	mDNS "github.com/miekg/dns"
)

func TestSanitizeExtraHeaders(t *testing.T) {
	in := map[string]string{
		"X-Custom":             "ok",
		"Niko-Ack":             "1",
		"Padding":              "bad",
		"padding-type-request": "0",
		"Padding-Type-Reply":   "0",
		"Proxy-Authorization":  "Basic hacked",
		"-force-quic":          "false",
		":authority":           "evil.example:443",
		"Connection":           "close",
		"Bad Name":             "x",
		"X-Bad-Val":            "a\nb",
	}
	got := sanitizeExtraHeaders(in)
	want := map[string]string{
		"X-Custom": "ok",
		"Niko-Ack": "1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sanitizeExtraHeaders = %v, want %v", got, want)
	}
	if sanitizeExtraHeaders(map[string]string{"Padding": "x"}) != nil {
		t.Fatal("expected nil when all extra headers are stripped")
	}
}

func TestPaddingConnNegotiatedNone(t *testing.T) {
	var pc paddingConn
	pc.applyPaddingTypeReply("0")
	if !pc.readerReplaceable() || !pc.writerReplaceable() {
		t.Fatal("expected padding disabled on reply 0")
	}
	if pc.frontHeadroom() != 0 || pc.rearHeadroom() != 0 || pc.writerMTU() != 0 {
		t.Fatal("expected zero headroom when padding disabled")
	}

	var wire bytes.Buffer
	payload := []byte("hello unpadded")
	if n, err := pc.writeWithPadding(&wire, payload); err != nil || n != len(payload) {
		t.Fatalf("writeWithPadding: n=%d err=%v", n, err)
	}
	if !bytes.Equal(wire.Bytes(), payload) {
		t.Fatalf("wire=%x, want raw %x", wire.Bytes(), payload)
	}

	out := make([]byte, len(payload))
	if n, err := pc.readWithPadding(&wire, out); err != nil || n != len(payload) || !bytes.Equal(out, payload) {
		t.Fatalf("readWithPadding: n=%d err=%v out=%q", n, err, out)
	}
}

func TestPaddingConnDefaultVariant1OnReply1OrMissing(t *testing.T) {
	var pc paddingConn
	pc.applyPaddingTypeReply("1")
	pc.applyPaddingTypeReply("")
	if pc.readerReplaceable() || pc.writerReplaceable() {
		t.Fatal("expected variant1 padding enabled")
	}
	if pc.frontHeadroom() != 3 || pc.rearHeadroom() != 255 {
		t.Fatalf("unexpected headroom: front=%d rear=%d", pc.frontHeadroom(), pc.rearHeadroom())
	}
}

func TestExperimentalOptionsJSONHelpers(t *testing.T) {
	raw := ""
	var err error
	raw, err = setQUICExperimentalOptionJSON(raw, "client_connection_options", "TBBR")
	if err != nil {
		t.Fatal(err)
	}
	raw, err = setQUICExperimentalOptionJSON(raw, "idle_connection_timeout_seconds", 45)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = setQUICExperimentalOptionJSON(raw, "quic_version", "RFCv2,RFCv1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err = setQUICExperimentalOptionJSON(raw, "disable_tls_zero_rtt", true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = setExperimentalOptionJSON(raw, "no_post_quantum", true)
	if err != nil {
		t.Fatal(err)
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["no_post_quantum"] != true {
		t.Fatalf("no_post_quantum = %v, want true", parsed["no_post_quantum"])
	}
	quicMap, ok := parsed["QUIC"].(map[string]any)
	if !ok {
		t.Fatalf("QUIC = %T, want map", parsed["QUIC"])
	}
	if quicMap["client_connection_options"] != "TBBR" ||
		quicMap["idle_connection_timeout_seconds"] != float64(45) ||
		quicMap["quic_version"] != "RFCv2,RFCv1" ||
		quicMap["disable_tls_zero_rtt"] != true {
		t.Fatalf("unexpected QUIC map: %v", quicMap)
	}
}

func TestFakeServerAddressDNS(t *testing.T) {
	fallback := func(ctx context.Context, req *mDNS.Msg) *mDNS.Msg {
		t.Fatalf("fallback should not be called for serverName query: %v", req.Question)
		return nil
	}

	resolver := wrapDNSResolverWithFakeServerAddress(fallback, "proxy.example")
	// The fake address is IPv4 where IPv4 routes, else IPv6, else loopback (selectFakeServerAddress): the
	// answer of its own family holds it, the other one is empty.
	want := selectFakeServerAddress()
	qA := new(mDNS.Msg)
	qA.SetQuestion("proxy.example.", mDNS.TypeA)
	respA := resolver(context.Background(), qA)
	qAAAA := new(mDNS.Msg)
	qAAAA.SetQuestion("proxy.example.", mDNS.TypeAAAA)
	respAAAA := resolver(context.Background(), qAAAA)
	if respA.Rcode != mDNS.RcodeSuccess || respAAAA.Rcode != mDNS.RcodeSuccess {
		t.Fatalf("rcode A=%d AAAA=%d, want success", respA.Rcode, respAAAA.Rcode)
	}
	answer, empty := respA, respAAAA
	if want.Is6() {
		answer, empty = respAAAA, respA
	}
	if len(answer.Answer) != 1 || len(empty.Answer) != 0 {
		t.Fatalf("for %v: A=%v AAAA=%v, want one record of its family", want, respA.Answer, respAAAA.Answer)
	}
	var got netip.Addr
	switch record := answer.Answer[0].(type) {
	case *mDNS.A:
		got, _ = netip.AddrFromSlice(record.A)
	case *mDNS.AAAA:
		got, _ = netip.AddrFromSlice(record.AAAA)
	}
	if got.Unmap() != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}
