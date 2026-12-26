package dnsparser

import "encoding/binary"

// UDPResponseLimit is the requestor's advertised DNS message size. Without
// EDNS, or with an advertisement below the DNS minimum, the limit is 512.
func UDPResponseLimit(question []byte) int {
	limit := 512
	if len(question) < dnsHeaderSize {
		return limit
	}
	header := parseHeader(question)
	_, _, end := extractQuestionSection(question, header)
	if start, size := findOPTRecordRange(question, header, end); size >= 5 && question[start] == 0 {
		limit = max(limit, int(binary.BigEndian.Uint16(question[start+3:start+5])))
	}
	return limit
}

// BoundUDPResponse enforces the requestor's EDNS UDP size limit: a response
// larger than the advertised limit is replaced by a truncated (TC) response
// carrying only the question and OPT record. This closes DNS amplification
// toward spoofed sources that never advertised a large receive buffer.
func BoundUDPResponse(question, response []byte) []byte {
	if len(response) <= UDPResponseLimit(question) {
		return response
	}
	if len(question) < dnsHeaderSize {
		return nil
	}
	header := parseHeader(question)
	questions, count, end := extractQuestionSection(question, header)
	optStart, optLen := findOPTRecordRange(question, header, end)
	out := make([]byte, dnsHeaderSize+len(questions)+optLen)
	copy(out[:2], question[:2])
	binary.BigEndian.PutUint16(out[2:4], buildResponseFlags(header.Flags, 0)|0x0200)
	binary.BigEndian.PutUint16(out[4:6], count)
	binary.BigEndian.PutUint16(out[10:12], uint16(getARCount(optLen)))
	copy(out[dnsHeaderSize:], questions)
	if optLen > 0 {
		copy(out[dnsHeaderSize+len(questions):], question[optStart:optStart+optLen])
	}
	if len(out) > UDPResponseLimit(question) {
		return nil
	}
	return out
}
