package dnswire

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type (
	// NSIDOption represents an EDNS0 NSID option per RFC 5001 Section 3.
	NSIDOption struct {
		Nsid string
	}

	// ClientSubnetOption represents an EDNS0 Client Subnet option per RFC 7871 Section 6.
	ClientSubnetOption struct {
		Address       net.IP
		Family        uint16
		SourceNetmask uint8
		ScopeNetmask  uint8
	}

	// CookieOption represents an EDNS0 Cookie option per RFC 7873 Section 3.
	CookieOption struct {
		ServerCookie []byte
		ClientCookie [8]byte
	}

	// EXPIREOption represents an EDNS0 EXPIRE option per RFC 7314 Section 3.
	EXPIREOption struct {
		Expire uint32
	}
)

// Option constants for EDNS0 options per RFC 6891 and companion RFCs.
const (
	OptionLLQ          uint16 = 1
	OptionUL           uint16 = 2
	OptionNSID         uint16 = 3
	OptionDAU          uint16 = 5
	OptionDHU          uint16 = 6
	OptionN3U          uint16 = 7
	OptionClientSubnet uint16 = 8
	OptionEXPIRE       uint16 = 9
	OptionCookie       uint16 = 10
	OptionTCPKeepalive uint16 = 11
	OptionPadding      uint16 = 12
	OptionChain        uint16 = 13
)

// ErrInvalidOPTOption is returned when an OPT option cannot be parsed.
var (
	ErrInvalidOPTOption = errors.New("invalid OPT option")
)

// ParseNSIDOption parses an NSID option from OPT record data.
func (o *OPTOption) ParseNSIDOption() (*NSIDOption, error) {
	if o.Code != OptionNSID {
		return nil, fmt.Errorf("option code %d is not NSID", o.Code)
	}

	// RFC 5001 Section 2.1: a query carries an empty NSID option; a response carries the payload.
	return &NSIDOption{
		Nsid: hex.EncodeToString(o.Data),
	}, nil
}

// BuildNSIDQueryOption returns the empty NSID option a resolver includes in a query.
func BuildNSIDQueryOption() OPTOption {
	return OPTOption{Code: OptionNSID}
}

// ParseClientSubnetOption parses a Client Subnet option from OPT record data.
func (o *OPTOption) ParseClientSubnetOption() (*ClientSubnetOption, error) {
	if o.Code != OptionClientSubnet {
		return nil, fmt.Errorf("option code %d is not Client Subnet", o.Code)
	}

	if len(o.Data) < 4 {
		return nil, ErrInvalidOPTOption
	}

	family := binary.BigEndian.Uint16(o.Data[0:2])
	sourceNetmask := o.Data[2]
	scopeNetmask := o.Data[3]

	var (
		address net.IP
		maxBits int
	)

	switch family {
	case 1:
		maxBits = net.IPv4len * 8
		address = make(net.IP, net.IPv4len)

	case 2:
		maxBits = net.IPv6len * 8
		address = make(net.IP, net.IPv6len)

	default:
		return nil, fmt.Errorf("unknown address family %d", family)
	}

	// RFC 7871 Section 6 (R7871-004): ADDRESS carries only the octets the prefix needs, so a prefix
	// longer than the family width implies too many ADDRESS octets.
	if int(sourceNetmask) > maxBits {
		return nil, ErrInvalidOPTOption
	}

	addrLen := (int(sourceNetmask) + 7) / 8
	if len(o.Data) != 4+addrLen {
		return nil, ErrInvalidOPTOption
	}

	copy(address, o.Data[4:4+addrLen])

	// RFC 7871 Section 6 (R7871-004): bits beyond SOURCE PREFIX-LENGTH must be zero.
	if rem := int(sourceNetmask) % 8; rem != 0 {
		if o.Data[4+addrLen-1]&byte(0xFF>>rem) != 0 {
			return nil, ErrInvalidOPTOption
		}
	}

	return &ClientSubnetOption{
		Family:        family,
		SourceNetmask: sourceNetmask,
		ScopeNetmask:  scopeNetmask,
		Address:       address,
	}, nil
}

// ParseCookieOption parses a Cookie option from OPT record data.
func (o *OPTOption) ParseCookieOption() (*CookieOption, error) {
	if o.Code != OptionCookie {
		return nil, fmt.Errorf("option code %d is not Cookie", o.Code)
	}

	// RFC 7873 Section 4: COOKIE is 8 octets (Client Cookie only) or 16..40 octets
	// (8-octet Client Cookie plus an 8..32-octet Server Cookie).
	if len(o.Data) != 8 && (len(o.Data) < 16 || len(o.Data) > 40) {
		return nil, ErrInvalidOPTOption
	}

	var cookie CookieOption

	copy(cookie.ClientCookie[:], o.Data[0:8])

	if len(o.Data) > 8 {
		cookie.ServerCookie = make([]byte, len(o.Data)-8)
		copy(cookie.ServerCookie, o.Data[8:])
	}

	return &cookie, nil
}

// ParseEXPIREOption parses an EXPIRE option from OPT record data.
func (o *OPTOption) ParseEXPIREOption() (*EXPIREOption, error) {
	if o.Code != OptionEXPIRE {
		return nil, fmt.Errorf("option code %d is not EXPIRE", o.Code)
	}

	if len(o.Data) < 4 {
		return nil, ErrInvalidOPTOption
	}

	expire := binary.BigEndian.Uint32(o.Data[0:4])

	return &EXPIREOption{
		Expire: expire,
	}, nil
}

// String returns a human-readable representation of the EXPIRE option.
func (e *EXPIREOption) String() string {
	return fmt.Sprintf("EXPIRE: %d seconds", e.Expire)
}

// BuildEXPIREOption creates the response form of the EDNS0 EXPIRE option (RFC 7314 Section 3.1).
func BuildEXPIREOption(expire uint32) OPTOption {
	data := make([]byte, 4)
	binary.BigEndian.PutUint32(data, expire)

	return OPTOption{
		Code:   OptionEXPIRE,
		Length: 4,
		Data:   data,
	}
}

// BuildEXPIREQueryOption creates the query form of the EDNS0 EXPIRE option: a zero-length option
// (RFC 7314 Section 2).
func BuildEXPIREQueryOption() OPTOption {
	return OPTOption{Code: OptionEXPIRE}
}

// ParseEXPIRE returns the parsed EXPIRE option if present.
func (o *OPTRecord) ParseEXPIRE() (*EXPIREOption, error) {
	opt := o.FindOptionByCode(OptionEXPIRE)
	if opt == nil {
		return nil, errors.New("EXPIRE option not found")
	}

	return opt.ParseEXPIREOption()
}

// String returns a human-readable representation of the Client Subnet option.
func (c *ClientSubnetOption) String() string {
	familyName := "unknown"

	switch c.Family {
	case 1:
		familyName = "IPv4"
	case 2:
		familyName = "IPv6"
	}

	return fmt.Sprintf("ClientSubnet: family=%s, source=/%d, scope=/%d, addr=%s",
		familyName, c.SourceNetmask, c.ScopeNetmask, c.Address)
}

// String returns a human-readable representation of the NSID option.
func (n *NSIDOption) String() string {
	return "NSID: " + n.Nsid
}

// String returns a human-readable representation of the Cookie option.
func (c *CookieOption) String() string {
	result := "Cookie: client=" + hex.EncodeToString(c.ClientCookie[:])
	if len(c.ServerCookie) > 0 {
		result += ", server=" + hex.EncodeToString(c.ServerCookie)
	}

	return result
}

// BuildClientSubnetOption creates an EDNS0 Client Subnet option. The address is masked to
// sourceNetmask and truncated to the octets the prefix needs, zero-padding the last octet.
func BuildClientSubnetOption(ip net.IP, sourceNetmask uint8) OPTOption {
	family := uint16(2)
	maxBits := 128
	addr := ip.To16()

	if ipv4 := ip.To4(); ipv4 != nil {
		family = 1
		maxBits = 32
		addr = ipv4
	}

	if addr == nil {
		addr = make(net.IP, 16)
	}

	if int(sourceNetmask) > maxBits {
		sourceNetmask = uint8(maxBits)
	}

	addrLen := (int(sourceNetmask) + 7) / 8

	data := make([]byte, 4+addrLen)
	binary.BigEndian.PutUint16(data[0:2], family)

	data[2] = sourceNetmask
	// data[3] is SCOPE PREFIX-LENGTH and is 0 in queries.
	copy(data[4:], addr[:addrLen])

	if rem := int(sourceNetmask) % 8; rem != 0 && addrLen > 0 {
		data[4+addrLen-1] &= uint8(0xFF) << (8 - rem)
	}

	return OPTOption{
		Code:   OptionClientSubnet,
		Length: uint16(len(data) & 0xFFFF),
		Data:   data,
	}
}

// BuildCookieOption creates an EDNS0 Cookie option with a client cookie.
func BuildCookieOption(clientCookie [8]byte) OPTOption {
	data := make([]byte, 8)
	copy(data, clientCookie[:])

	return OPTOption{
		Code:   OptionCookie,
		Length: 8,
		Data:   data,
	}
}

// FindOptionByCode returns the first option matching the given code.
func (o *OPTRecord) FindOptionByCode(code uint16) *OPTOption {
	for i := range o.Options {
		if o.Options[i].Code == code {
			return &o.Options[i]
		}
	}

	return nil
}

// ParseNSID returns the parsed NSID option if present.
func (o *OPTRecord) ParseNSID() (*NSIDOption, error) {
	opt := o.FindOptionByCode(OptionNSID)
	if opt == nil {
		return nil, errors.New("NSID option not found")
	}

	return opt.ParseNSIDOption()
}

// ParseClientSubnet returns the parsed Client Subnet option if present.
func (o *OPTRecord) ParseClientSubnet() (*ClientSubnetOption, error) {
	opt := o.FindOptionByCode(OptionClientSubnet)
	if opt == nil {
		return nil, errors.New("client subnet option not found")
	}

	return opt.ParseClientSubnetOption()
}

// ParseCookie returns the parsed Cookie option if present.
func (o *OPTRecord) ParseCookie() (*CookieOption, error) {
	opt := o.FindOptionByCode(OptionCookie)
	if opt == nil {
		return nil, errors.New("cookie option not found")
	}

	return opt.ParseCookieOption()
}

// Encode serializes the OPT record back to wire format.
func (o *OPTRecord) Encode() []byte {
	buf := make([]byte, 0, 11)

	buf = append(buf,
		0x00, byte(TypeOPT>>8), byte(TypeOPT&0xFF),
		byte(o.UDPSize>>8), byte(o.UDPSize&0xFF),
		o.ExtRCODE, o.Version,
		byte(o.Flags>>8), byte(o.Flags&0xFF),
	)

	optionsData := o.encodeOptions()

	buf = append(buf, byte((len(optionsData)>>8)&0xFF), byte(len(optionsData)&0xFF))
	buf = append(buf, optionsData...)

	return buf
}

func (o *OPTRecord) encodeOptions() []byte {
	var data []byte

	for i := range o.Options {
		opt := &o.Options[i]

		data = append(data,
			byte(opt.Code>>8), byte(opt.Code&0xFF),
			byte(opt.Length>>8), byte(opt.Length&0xFF),
		)
		data = append(data, opt.Data...)
	}

	return data
}

// String returns a human-readable representation of the OPT record.
func (o *OPTRecord) String() string {
	parts := []string{
		"OPT: udpSize=" + strconv.FormatUint(uint64(o.UDPSize), 10),
		"extRcode=" + strconv.FormatUint(uint64(o.ExtRCODE), 10),
		"version=" + strconv.FormatUint(uint64(o.Version), 10),
		"flags=0x" + fmt.Sprintf("%04x", o.Flags),
		"options=" + strconv.Itoa(len(o.Options)),
	}

	return strings.Join(parts, ", ")
}
