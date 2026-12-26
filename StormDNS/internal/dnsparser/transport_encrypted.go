package dnsparser

import (
	"bytes"
	"encoding/binary"

	baseCodec "stormdns-go/internal/basecodec"
	"stormdns-go/internal/compression"
	Enums "stormdns-go/internal/enums"
	"stormdns-go/internal/security"
	VpnProto "stormdns-go/internal/vpnproto"
)

// BuildEncryptedVPNResponsePacket encrypts the complete compressed frame
// before placing it into TXT answers. Session identifiers, packet metadata
// and payload are all covered by the downstream codec.
func BuildEncryptedVPNResponsePacket(questionPacket []byte, answerName string, packet VpnProto.Packet, baseEncode bool, codec *security.Codec) ([]byte, error) {
	raw, err := VpnProto.BuildRawAuto(VpnProto.BuildOptions{
		SessionID: packet.SessionID, PacketType: packet.PacketType,
		SessionCookie: packet.SessionCookie, StreamID: packet.StreamID,
		SequenceNum: packet.SequenceNum, FragmentID: packet.FragmentID,
		TotalFragments: packet.TotalFragments, CompressionType: packet.CompressionType,
		Payload: packet.Payload,
	}, compression.DefaultMinSize)
	if err != nil {
		return nil, err
	}
	question, err := ParsePacketLite(questionPacket)
	if err != nil || !question.HasQuestion {
		return nil, ErrInvalidQuestion
	}
	ciphertext, err := codec.EncryptDownstream(raw, downstreamQuestionContext(question.FirstQuestion))
	if err != nil {
		return nil, err
	}
	chunks, err := buildEncryptedTXTAnswerChunks(ciphertext, baseEncode)
	if err != nil {
		return nil, err
	}
	if len(chunks) == 1 {
		return buildSingleTXTResponsePacket(questionPacket, answerName, chunks[0])
	}
	return BuildTXTResponsePacket(questionPacket, answerName, chunks)
}

// ExtractEncryptedVPNResponse never falls back to plaintext: the assembled
// ciphertext is authenticated/decrypted before any VPN parsing.
func ExtractEncryptedVPNResponse(packet []byte, baseEncoded bool, codec *security.Codec) (VpnProto.Packet, error) {
	parsed, err := ParsePacket(packet)
	if err != nil {
		return VpnProto.Packet{}, err
	}
	answers := extractEncryptedTXTAnswerPayloads(parsed)
	if len(answers) == 0 {
		return VpnProto.Packet{}, ErrTXTAnswerMissing
	}
	ciphertext, err := assembleEncryptedTXTAnswers(answers, baseEncoded)
	if err != nil {
		return VpnProto.Packet{}, err
	}
	if len(parsed.Questions) == 0 {
		return VpnProto.Packet{}, ErrInvalidQuestion
	}
	raw, err := codec.DecryptDownstream(ciphertext, downstreamQuestionContext(parsed.Questions[0]))
	if err != nil {
		return VpnProto.Packet{}, err
	}
	return VpnProto.ParseInflated(raw)
}

// Bind replies to the query they answer. Name parsing lowercases ASCII
// labels, so resolver ID changes and 0x20 case randomization do not affect
// authentication; a captured reply cannot be rewrapped under another query.
func downstreamQuestionContext(question Question) []byte {
	context := make([]byte, 0, len(question.Name)+5)
	context = append(context, question.Name...)
	context = append(context, 0)
	context = binary.BigEndian.AppendUint16(context, question.Type)
	return binary.BigEndian.AppendUint16(context, question.Class)
}

// Ciphertext has no readable VPN header, so each TXT chunk carries its own
// index/total: resolver reordering and identical duplicates are harmless,
// missing or conflicting chunks are rejected before decryption.
func buildEncryptedTXTAnswerChunks(ciphertext []byte, baseEncoded bool) ([][]byte, error) {
	chunkSize := maxTXTAnswerPayload - 2
	if baseEncoded {
		chunkSize = maxTXTEncodedChunk - 2
	}
	count := (len(ciphertext) + chunkSize - 1) / chunkSize
	if count == 0 || count > 255 {
		return nil, ErrTXTAnswerTooLarge
	}
	chunks := make([][]byte, 0, count)
	for i, start := 0, 0; start < len(ciphertext); i, start = i+1, start+chunkSize {
		end := min(start+chunkSize, len(ciphertext))
		chunk := make([]byte, 2+end-start)
		chunk[0], chunk[1] = byte(i), byte(count)
		copy(chunk[2:], ciphertext[start:end])
		chunks = append(chunks, buildTXTAnswerChunk(chunk, baseEncoded))
	}
	return chunks, nil
}

func assembleEncryptedTXTAnswers(answers [][]byte, baseEncoded bool) ([]byte, error) {
	var chunks [255][]byte
	count, seen, size := 0, 0, 0
	for _, chunk := range answers {
		if baseEncoded {
			decoded, err := baseCodec.DecodeRawBase64(chunk)
			if err != nil {
				return nil, err
			}
			chunk = decoded
		}
		if len(chunk) < 3 || chunk[1] == 0 || chunk[0] >= chunk[1] {
			return nil, ErrTXTAnswerMalformed
		}
		if count == 0 {
			count = int(chunk[1])
		} else if count != int(chunk[1]) {
			return nil, ErrTXTAnswerMalformed
		}
		index := int(chunk[0])
		if chunks[index] != nil {
			if !bytes.Equal(chunks[index], chunk[2:]) {
				return nil, ErrTXTAnswerMalformed
			}
			continue
		}
		chunks[index] = chunk[2:]
		seen++
		size += len(chunk) - 2
	}
	if count == 0 || seen != count {
		return nil, ErrTXTAnswerMalformed
	}
	ciphertext := make([]byte, 0, size)
	for i := 0; i < count; i++ {
		ciphertext = append(ciphertext, chunks[i]...)
	}
	return ciphertext, nil
}

func extractEncryptedTXTAnswerPayloads(parsed Packet) [][]byte {
	var payloads [][]byte
	for _, answer := range parsed.Answers {
		if answer.Type != Enums.DNS_RECORD_TYPE_TXT {
			continue
		}
		if raw := extractTXTBytes(answer.RData); len(raw) != 0 {
			payloads = append(payloads, raw)
		}
	}
	return payloads
}
