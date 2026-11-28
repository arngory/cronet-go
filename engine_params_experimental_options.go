package cronet

import (
	"encoding/json"
	"strings"
)

func setExperimentalOptionJSON(raw string, key string, value any) (string, error) {
	options := strings.TrimSpace(raw)

	experimentalOptions := make(map[string]any)
	if options != "" {
		if err := json.Unmarshal([]byte(options), &experimentalOptions); err != nil {
			return "", err
		}
	}

	if value == nil {
		delete(experimentalOptions, key)
	} else {
		experimentalOptions[key] = value
	}

	encoded, err := json.Marshal(experimentalOptions)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func setQUICExperimentalOptionJSON(raw string, key string, value any) (string, error) {
	options := strings.TrimSpace(raw)
	experimentalOptions := make(map[string]any)
	if options != "" {
		if err := json.Unmarshal([]byte(options), &experimentalOptions); err != nil {
			return "", err
		}
	}
	quic, _ := experimentalOptions["QUIC"].(map[string]any)
	if value != nil {
		if quic == nil {
			quic = make(map[string]any)
		}
		quic[key] = value
	} else {
		delete(quic, key)
	}
	if len(quic) == 0 {
		delete(experimentalOptions, "QUIC")
	} else {
		experimentalOptions["QUIC"] = quic
	}
	encoded, err := json.Marshal(experimentalOptions)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func (p EngineParams) SetExperimentalOption(key string, value any) error {
	encoded, err := setExperimentalOptionJSON(p.ExperimentalOptions(), key, value)
	if err != nil {
		return err
	}
	p.SetExperimentalOptions(encoded)
	return nil
}

func (p EngineParams) SetAsyncDNS(enable bool) error {
	if !enable {
		return p.SetExperimentalOption("AsyncDNS", nil)
	}
	return p.SetExperimentalOption("AsyncDNS", map[string]any{
		"enable": true,
	})
}

// SetDNSServerOverride configures Cronet's built-in DNS client to exclusively use the
// provided nameserver addresses.
//
// The nameserver entries must be IP literals, in "ip:port" form (IPv6 in "[ip]:port"
// form). Passing an empty slice disables the override.
func (p EngineParams) SetDNSServerOverride(nameservers []string) error {
	if len(nameservers) == 0 {
		return p.SetExperimentalOption("DnsServerOverride", nil)
	}
	return p.SetExperimentalOption("DnsServerOverride", map[string]any{
		"nameservers": nameservers,
	})
}

// SetHostResolverRules sets rules to override DNS resolution.
// Format: "MAP hostname ip" or "MAP *.example.com ip" or "EXCLUDE hostname".
// Multiple rules can be separated by commas: "MAP foo 1.2.3.4, MAP bar 5.6.7.8".
// See net/dns/mapped_host_resolver.h for full format.
func (p EngineParams) SetHostResolverRules(rules string) error {
	if rules == "" {
		return p.SetExperimentalOption("HostResolverRules", nil)
	}
	return p.SetExperimentalOption("HostResolverRules", map[string]any{
		"host_resolver_rules": rules,
	})
}

// SetUseDnsHttpsSvcb enables or disables DNS HTTPS SVCB record lookups.
// When enabled, Chromium will query DNS for HTTPS records (type 65) which can
// contain ECH (Encrypted Client Hello) configurations and ALPN hints.
// This is required for ECH support.
func (p EngineParams) SetUseDnsHttpsSvcb(enable bool) error {
	return p.SetExperimentalOption("UseDnsHttpsSvcb", map[string]any{
		"enable": enable,
	})
}

func (p EngineParams) SetHTTP2Options(sessionMaxReceiveWindowSize, initialWindowSize uint64) error {
	return p.SetExperimentalOption("HTTP2Options", map[string]any{
		"session_max_recv_window_size": sessionMaxReceiveWindowSize,
		"initial_window_size":          initialWindowSize,
	})
}

// SetQUICOptions configures Cronet's QUIC parameters.
//
// connectionOptions is advertised to the server as the QUIC COPT tag list and only
// selects behavior on the peer; client_connection_options is never serialized and is
// the only tag list QUICHE consults for local client behavior, including the send-side
// congestion control algorithm (QuicConfig::HasClientRequestedIndependentOption reads
// client_connection_options_ when the perspective is client).
func (p EngineParams) SetQUICOptions(connectionOptions string, clientConnectionOptions string, initialStreamRecvWindowSize, initialSessionRecvWindowSize uint64) error {
	options := map[string]any{}
	if connectionOptions != "" {
		options["connection_options"] = connectionOptions
	}
	if clientConnectionOptions != "" {
		options["client_connection_options"] = clientConnectionOptions
	}
	if initialStreamRecvWindowSize > 0 {
		options["initial_stream_recv_window_size"] = initialStreamRecvWindowSize
	}
	if initialSessionRecvWindowSize > 0 {
		options["initial_session_recv_window_size"] = initialSessionRecvWindowSize
	}
	if len(options) == 0 {
		return p.SetExperimentalOption("QUIC", nil)
	}
	return p.SetExperimentalOption("QUIC", options)
}

// SetQUICAllowUnknownCertRoots sets or clears allow_unknown_cert_roots in the "QUIC" dictionary, beside what is
// there. With it QUIC takes a server whose chain verifies against a locally trusted root (one of SSL_CERT_FILE on
// Linux and Android); without it QUIC wants a root Chromium knows, as Chrome does, and ends such a session as a
// protocol error. Nothing else of the verification changes: the chain, the name, the dates and the key pins are
// checked as before. A library before arngory/naiveproxy 46938b7 does not know the key.
//
// Call it after SetQUICOptions, which writes the dictionary anew.
func (p EngineParams) SetQUICAllowUnknownCertRoots(allow bool) error {
	var value any
	if allow {
		value = true
	}
	return p.updateQUICOption("allow_unknown_cert_roots", value)
}

func (p EngineParams) updateQUICOption(key string, value any) error {
	encoded, err := setQUICExperimentalOptionJSON(p.ExperimentalOptions(), key, value)
	if err != nil {
		return err
	}
	p.SetExperimentalOptions(encoded)
	return nil
}

// SetQUICIdleTimeout sets idle_connection_timeout_seconds in the "QUIC" dictionary.
// Passing <= 0 clears the override. Call after SetQUICOptions.
func (p EngineParams) SetQUICIdleTimeout(seconds int) error {
	var value any
	if seconds > 0 {
		value = seconds
	}
	return p.updateQUICOption("idle_connection_timeout_seconds", value)
}

// SetQUICVersion sets quic_version (e.g. "RFCv2,RFCv1" or "RFCv1") in the "QUIC" dictionary.
// Passing "" clears the override. Call after SetQUICOptions.
func (p EngineParams) SetQUICVersion(version string) error {
	var value any
	if version != "" {
		value = version
	}
	return p.updateQUICOption("quic_version", value)
}

// SetQUICDisableTLSZeroRTT sets or clears disable_tls_zero_rtt in the "QUIC" dictionary.
// Call after SetQUICOptions.
func (p EngineParams) SetQUICDisableTLSZeroRTT(disable bool) error {
	var value any
	if disable {
		value = true
	}
	return p.updateQUICOption("disable_tls_zero_rtt", value)
}

// SetSSLNoPostQuantum sets or clears the top-level "no_post_quantum" boolean option.
// When enabled on a libcronet built with the matching patch, post-quantum key agreement
// (X25519MLKEM768) is omitted from TLS ClientHellos to avoid DPI drops on oversized handshakes.
func (p EngineParams) SetSSLNoPostQuantum(disable bool) error {
	if !disable {
		return p.SetExperimentalOption("no_post_quantum", nil)
	}
	return p.SetExperimentalOption("no_post_quantum", true)
}

func (p EngineParams) SetSocketPoolOptions(maxPerPool, maxPerProxyChain, maxPerGroup int) error {
	return p.SetExperimentalOption("SocketPoolOptions", map[string]any{
		"max_sockets_per_pool":        maxPerPool,
		"max_sockets_per_proxy_chain": maxPerProxyChain,
		"max_sockets_per_group":       maxPerGroup,
	})
}
