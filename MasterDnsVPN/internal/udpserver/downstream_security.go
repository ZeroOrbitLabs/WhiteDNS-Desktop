package udpserver

import (
	DnsParser "masterdnsvpn-go/internal/dnsparser"
	"masterdnsvpn-go/internal/security"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// buildTunnelResponse honours the negotiated downstream mode: only sessions
// whose client set DownstreamEncryptedFlag get encrypted replies, so old
// clients keep the plaintext format byte-for-byte.
func (s *Server) buildTunnelResponse(questionPacket []byte, requestName string, packet VpnProto.Packet, mode uint8) ([]byte, error) {
	baseEncode := mode&mtuProbeModeBase64 != 0
	if mode&security.DownstreamEncryptedFlag != 0 {
		if s.codec == nil || s.codec.Method() == 0 {
			return nil, security.ErrInvalidCiphertext
		}
		return DnsParser.BuildEncryptedVPNResponsePacket(questionPacket, requestName, packet, baseEncode, s.codec)
	}
	return DnsParser.BuildVPNResponsePacket(questionPacket, requestName, packet, baseEncode)
}
