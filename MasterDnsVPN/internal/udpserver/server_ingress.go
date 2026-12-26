// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================

package udpserver

import (
	"errors"
	"fmt"
	"time"

	DnsParser "masterdnsvpn-go/internal/dnsparser"
	domainMatcher "masterdnsvpn-go/internal/domainmatcher"
	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func (s *Server) handlePacket(packet []byte, sourceIP ...string) []byte {
	parsed, err := DnsParser.ParseDNSRequestLite(packet)
	if err != nil {
		if errors.Is(err, DnsParser.ErrNotDNSRequest) || errors.Is(err, DnsParser.ErrPacketTooShort) {
			return nil
		}

		return s.buildNoDataResponseLogged(packet, "request-parse-failed")
	}

	return s.handleParsedPacket(packet, parsed, nil, sourceIP...)
}

func (s *Server) handleParsedPacket(packet []byte, parsed DnsParser.LitePacket, err error, sourceIP ...string) []byte {
	if err != nil || parsed.Header.QR != 0 {
		return nil
	}

	if !parsed.HasQuestion {
		return s.buildNoDataResponseLogged(packet, "request-has-no-question")
	}

	decision := s.domainMatcher.Match(parsed)
	switch decision.Action {
	case domainMatcher.ActionProcess:
		response := s.handleTunnelCandidate(packet, parsed, decision, sourceIP...)
		if response != nil {
			return response
		}

		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-process-failed")
	case domainMatcher.ActionFormatError:
		return s.buildFormatErrorResponseLiteLogged(packet, parsed, decision.Reason)
	case domainMatcher.ActionNoData:
		if decision.Reason == "unauthorized-domain" {
			return s.buildNameErrorResponseLiteLogged(packet, parsed, decision.Reason)
		}
		return s.buildNoDataResponseLiteLogged(packet, parsed, decision.Reason)
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, "domain-match-unknown-action")
	}
}
func (s *Server) handleTunnelCandidate(packet []byte, parsed DnsParser.LitePacket, decision domainMatcher.Decision, sourceIP ...string) []byte {
	// Parse without inflating: decompression happens only after the packet
	// is tied to a validated session (post-session) or passes the strict
	// pre-session shape bound below, so unauthenticated senders cannot make
	// the server expand compressed payloads at will.
	vpnPacket, err := VpnProto.ParseFromLabels(decision.Labels, s.codec)
	if err != nil {
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-parse-failed")
	}

	if isPreSessionRequestType(vpnPacket.PacketType) {
		source := ""
		if len(sourceIP) > 0 {
			source = sourceIP[0]
		}
		if !s.preSessionLimiter.allow(source, time.Now()) {
			return nil
		}
	}
	return s.handleReplayProtectedPacket(packet, parsed, decision, vpnPacket, func() []byte {
		return s.dispatchTunnelCandidate(packet, parsed, decision, vpnPacket)
	})
}

func (s *Server) dispatchTunnelCandidate(packet []byte, parsed DnsParser.LitePacket, decision domainMatcher.Decision, vpnPacket VpnProto.Packet) []byte {

	if vpnPacket.PacketType == Enums.PACKET_SESSION_CLOSE {
		s.handleSessionCloseNotice(vpnPacket, time.Now())
		return s.buildNoDataResponseLiteLogged(packet, parsed, "session-close-notice")
	}

	if !isPreSessionRequestType(vpnPacket.PacketType) {
		validation := s.validatePostSessionPacket(packet, decision.RequestName, vpnPacket)
		if !validation.ok {
			return validation.response
		}
		inflated, inflateErr := VpnProto.InflatePayload(vpnPacket)
		if inflateErr != nil {
			return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-inflate-failed")
		}
		vpnPacket = inflated

		if !s.handlePostSessionPacket(vpnPacket, validation.record) {
			return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("post-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
		}

		return s.serveQueuedOrPong(packet, decision.RequestName, validation.record, time.Now())
	}

	if len(vpnPacket.Payload) > 1024 {
		return s.buildNoDataResponseLiteLogged(packet, parsed, "pre-session-payload-too-large")
	}
	inflated, inflateErr := VpnProto.InflatePayload(vpnPacket)
	if inflateErr != nil {
		return s.buildNoDataResponseLiteLogged(packet, parsed, "vpn-proto-inflate-failed")
	}
	vpnPacket = inflated

	switch vpnPacket.PacketType {
	case Enums.PACKET_MTU_UP_REQ:
		return s.handleMTUUpRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_MTU_DOWN_REQ:
		return s.handleMTUDownRequest(packet, parsed, decision, vpnPacket)
	case Enums.PACKET_SESSION_INIT:
		return s.handleSessionInitRequest(packet, decision, vpnPacket)
	default:
		return s.buildNoDataResponseLiteLogged(packet, parsed, fmt.Sprintf("pre-session-unhandled-%s", Enums.PacketTypeName(vpnPacket.PacketType)))
	}
}
