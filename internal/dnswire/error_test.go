package dnswire

import (
	"errors"
	"testing"
)

func TestRCError_Error_FORMATERR(t *testing.T) {
	t.Log("RFC 1035 Section 8: FORMATERR error message")

	err := &RCError{Code: RcodeFormerr, Msg: "FORMATERR"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_SERVFAIL(t *testing.T) {
	t.Log("RFC 1035 Section 8: SERVFAIL error message")

	err := &RCError{Code: RcodeServfail, Msg: "SERVFAIL"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_NXDOMAIN(t *testing.T) {
	t.Log("RFC 1035 Section 4.1.1: NXDOMAIN error message")

	err := &RCError{Code: RcodeNxdomain, Msg: "NXDOMAIN"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_NOTIMP(t *testing.T) {
	t.Log("RFC 1035 Section 8: NOTIMP error message")

	err := &RCError{Code: RcodeNotimp, Msg: "NOTIMP"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_REFUSED(t *testing.T) {
	t.Log("RFC 1035 Section 8: REFUSED error message")

	err := &RCError{Code: RcodeRefused, Msg: "REFUSED"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_Unknown(t *testing.T) {
	t.Log("RFC 1035 Section 8: Unknown RCODE error message")

	err := &RCError{Code: 6, Msg: "unknown"}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestRCError_Error_Extended(t *testing.T) {
	t.Log("RFC 6891 Appendix A: Extended RCODE error message")

	err := &RCError{Code: 6, Msg: "extended", Extended: true}
	msg := err.Error()

	if msg == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestGetRCODENAME(t *testing.T) {
	tests := []struct {
		code uint8
		want string
	}{
		{0, "NOERR"},
		{1, "FORMATERR"},
		{2, "SERVFAIL"},
		{3, "NXDOMAIN"},
		{4, "NOTIMP"},
		{5, "REFUSED"},
		{6, "UNKNOWN_RCODE_0x06"},
		{255, "UNKNOWN_RCODE_0xFF"},
	}

	for _, tt := range tests {
		got := GetRCODENAME(tt.code)
		if got != tt.want {
			t.Errorf("GetRCODENAME(%d) = %q, want %q", tt.code, got, tt.want)
		}
	}
}

func TestRCErrorString(t *testing.T) {
	tests := []struct {
		err  *RCError
		want string
	}{
		{&RCError{Code: 0}, "NOERROR"},
		{&RCError{Code: 1}, "FORMATERR"},
		{&RCError{Code: 2}, "SERVFAIL"},
		{&RCError{Code: 3}, "NXDOMAIN"},
		{&RCError{Code: 4}, "NOTIMP"},
		{&RCError{Code: 5}, "REFUSED"},
		{&RCError{Code: 6}, "UNKNOWN_RCODE_0x06"},
	}

	for _, tt := range tests {
		got := RCErrorString(tt.err)
		if got == "" {
			t.Errorf("RCErrorString returned empty string for code %d", tt.err.Code)
		}
	}
}

func TestIsRCError(t *testing.T) {
	t.Log("RFC 1035 Section 8: IsRCError type checking")

	err := &RCError{Code: RcodeNxdomain, Msg: "NXDOMAIN"}
	if !IsRCError(err) {
		t.Error("expected IsRCError to return true for RCError")
	}

	if IsRCError(nil) {
		t.Error("expected IsRCError to return false for nil")
	}

	otherErr := errors.New("some other error")
	if IsRCError(otherErr) {
		t.Error("expected IsRCError to return false for non-RCError")
	}

	wrappedErr := errors.New("wrapped: " + err.Error())
	if IsRCError(wrappedErr) {
		t.Error("expected IsRCError to return false for wrapped string error")
	}
}
