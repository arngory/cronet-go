package main

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestFormatSubject(t *testing.T) {
	attribute := func(oid asn1.ObjectIdentifier, value any) pkix.AttributeTypeAndValue {
		return pkix.AttributeTypeAndValue{Type: oid, Value: value}
	}
	subject := pkix.RDNSequence{
		{attribute(asn1.ObjectIdentifier{2, 5, 4, 6}, "HU")},
		{attribute(asn1.ObjectIdentifier{2, 5, 4, 10}, " Example, Inc. <\"CA\">")},
		// organizationIdentifier and emailAddress: Go 1.27 prints them as text
		{
			attribute(asn1.ObjectIdentifier{2, 5, 4, 97}, "VATHU-1"),
			attribute(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, "a@b"),
		},
		{attribute(asn1.ObjectIdentifier{2, 5, 4, 3}, "#Root+CA; \\ ")},
	}
	want := `CN=\#Root\+CA\; \\\ ,2.5.4.97=#130756415448552d31+1.2.840.113549.1.9.1=#0c03614062,` +
		`O=\ Example\, Inc. \<\"CA\"\>,C=HU`
	if got := formatSubject(subject); got != want {
		t.Fatalf("formatSubject:\n got %s\nwant %s", got, want)
	}

	// what encoding/asn1 decodes a certificate's subject to: an IA5String email address is marshalled again as a
	// UTF8String, # only escaped first, a space only at either end
	der, err := asn1.Marshal(pkix.RDNSequence{
		{attribute(asn1.ObjectIdentifier{2, 5, 4, 11}, "a #b c")},
		{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte("x@y")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded pkix.RDNSequence
	if _, err := asn1.Unmarshal(der, &decoded); err != nil {
		t.Fatal(err)
	}
	want = `1.2.840.113549.1.9.1=#0c03784079,OU=a #b c`
	if got := formatSubject(decoded); got != want {
		t.Fatalf("formatSubject of a decoded subject:\n got %s\nwant %s", got, want)
	}
}
