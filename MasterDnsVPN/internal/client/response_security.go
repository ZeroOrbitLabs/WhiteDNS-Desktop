package client

import (
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	Enums "masterdnsvpn-go/internal/enums"
	"masterdnsvpn-go/internal/security"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

func (c *Client) encryptedDownstream() bool {
	return c != nil && !c.cfg.LegacyDownstream && c.codec != nil && c.codec.Method() != 0
}

func (c *Client) configuredResponseMode() uint8 {
	var mode uint8
	if c != nil && c.cfg.BaseEncodeData {
		mode = mtuProbeBase64Reply
	}
	if c.encryptedDownstream() {
		mode |= security.DownstreamEncryptedFlag
	}
	return mode
}

// extractVPNResponse never falls back to plaintext when the negotiated mode
// is encrypted: a forged or reflected plaintext frame is rejected here.
func (c *Client) extractVPNResponse(data []byte, base64 bool) (VpnProto.Packet, error) {
	if c.encryptedDownstream() {
		return DnsParser.ExtractEncryptedVPNResponse(data, base64, c.codec)
	}
	return DnsParser.ExtractVPNResponse(data, base64)
}

// acceptsSessionResponse rejects stale/cross-session downstream traffic
// before ACK generation, resolver scoring or stream dispatch. ERROR_DROP
// deliberately carries no cookie for unknown sessions.
func (c *Client) acceptsSessionResponse(packet VpnProto.Packet) bool {
	if c == nil || !c.sessionReady || packet.SessionID != c.sessionID {
		return false
	}
	if packet.PacketType == Enums.PACKET_ERROR_DROP {
		return true
	}
	return packet.SessionCookie == c.sessionCookie
}
