package dnswire

import (
	"errors"
	"fmt"
)

type (
	// HINFORecord represents an HINFO (Host Information) record per RFC 1035 Section 3.3.11.
	HINFORecord struct {
		CPU string
		OS  string
	}

	// WKSRecord represents a WKS (Well-Known Service) record per RFC 1035 Section 3.4.2.
	// OBSOLETE but still parseable.
	WKSRecord struct {
		Address  netIP
		Bitmap   []byte
		Protocol uint8
	}

	netIP = []byte

	// NULLRecord represents a NULL (Experimental) record per RFC 1035 Section 3.4.5.
	// OBSOLETE.
	NULLRecord struct {
		Data []byte
	}
)

// ErrInvalidHINFO is returned when HINFO record parsing fails.
// ErrInvalidWKS is returned when WKS record parsing fails.
// ErrInvalidNULL is returned when NULL record parsing fails.
var (
	ErrInvalidHINFO = errors.New("invalid HINFO record")
	ErrInvalidWKS   = errors.New("invalid WKS record")
	ErrInvalidNULL  = errors.New("invalid NULL record")
)

// ParseHINFORecord parses an HINFO record from DNS response data.
func ParseHINFORecord(data []byte, offset int) (*HINFORecord, int, error) {
	cpu, err := parseLengthPrefixedString(data, offset)
	if err != nil {
		return nil, offset, ErrInvalidHINFO
	}

	offset = cpu.Next

	os, err := parseLengthPrefixedString(data, offset)
	if err != nil {
		return nil, offset, ErrInvalidHINFO
	}

	return &HINFORecord{
		CPU: cpu.Value,
		OS:  os.Value,
	}, os.Next, nil
}

// ParseWKSRecord parses a WKS record from DNS response data.
func ParseWKSRecord(data []byte, offset int) (*WKSRecord, int, error) {
	if offset+5 > len(data) {
		return nil, offset, ErrInvalidWKS
	}

	address := make([]byte, 4)
	copy(address, data[offset:offset+4])

	offset += 4

	protocol := data[offset]

	offset++

	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidWKS
	}

	bitmap := make([]byte, remaining)
	copy(bitmap, data[offset:])

	offset += remaining

	return &WKSRecord{
		Address:  address,
		Protocol: protocol,
		Bitmap:   bitmap,
	}, offset, nil
}

// CoversPort checks if the WKS bitmap includes the given port.
func (w *WKSRecord) CoversPort(port uint16) bool {
	byteNum := port / 8
	bitNum := port % 8

	if int(byteNum) >= len(w.Bitmap) {
		return false
	}

	return (w.Bitmap[byteNum] & (0x80 >> bitNum)) != 0
}

// ParseNULLRecord parses a NULL record from DNS response data.
func ParseNULLRecord(data []byte, offset int) (*NULLRecord, int, error) {
	remaining := len(data) - offset
	if remaining <= 0 {
		return nil, offset, ErrInvalidNULL
	}

	result := make([]byte, remaining)
	copy(result, data[offset:])

	offset += remaining

	return &NULLRecord{Data: result}, offset, nil
}

// String returns a human-readable representation of the HINFO record.
func (h *HINFORecord) String() string {
	return "HINFO: cpu=" + h.CPU + ", os=" + h.OS
}

// String returns a human-readable representation of the WKS record.
func (w *WKSRecord) String() string {
	return fmt.Sprintf("WKS: address=%v, protocol=%d, bitmap=%d bytes",
		w.Address, w.Protocol, len(w.Bitmap))
}

// String returns a human-readable representation of the NULL record.
func (n *NULLRecord) String() string {
	return fmt.Sprintf("NULL: %d bytes", len(n.Data))
}
