package firmware

import (
	"bytes"
	"encoding/hex"
	"net"
	"path/filepath"
	"testing"

	"github.com/brennoo/rtl51/internal/testfw"
)

func TestGenerateOTPVectors(t *testing.T) {
	// Test vector 1: encuid.py default UID "10093f30"
	// echo -n "10093f3010093f30" | openssl enc -nopad -aes-128-ecb -K $(printf '59494F4754fff00\0' | xxd -p) | xxd -l 8 -p
	otpV1, err := GenerateOTP(OTPAlgoV1, DefaultUIDV1)
	if err != nil {
		t.Fatalf("GenerateOTP(OTPAlgoV1) failed: %v", err)
	}
	if len(otpV1) != 16 {
		t.Fatalf("expected 16-byte ASCII hex OTP for V1, got %d", len(otpV1))
	}
	// Verify against README.md vector for 10093f30
	wantV1ASCII := "572dad0d4ff6c745"
	if string(otpV1) != wantV1ASCII {
		t.Errorf("OTPAlgoV1 mismatch: got %q, want %q", string(otpV1), wantV1ASCII)
	}

	// Test vector 2: encuid2 E6632C25A344B330 from SWTG118AS/README.md line 371:
	// > 8b6b188f4c89279608de84cc514a4cff2caab8223dac2ecbada0909e4698626e
	otpV2, err := GenerateOTP(OTPAlgoV2_1, DefaultUIDV2)
	if err != nil {
		t.Fatalf("GenerateOTP(OTPAlgoV2_1) failed: %v", err)
	}
	gotV2Hex := hex.EncodeToString(otpV2)
	wantV2Hex := "8b6b188f4c89279608de84cc514a4cff2caab8223dac2ecbada0909e4698626e"
	if gotV2Hex != wantV2Hex {
		t.Errorf("OTPAlgoV2_1 mismatch:\ngot:  %s\nwant: %s", gotV2Hex, wantV2Hex)
	}
}

func TestInspectAllFirmwares(t *testing.T) {
	const dumpsRoot = "../../firmwares"
	tests := []struct {
		relPath      string
		wantSize     int
		wantActive   int
		wantKind     ImageKind
		wantChecksum bool
		wantOTPAlgo  OTPAlgo
		wantChipID   uint32
		wantBaud     int
		wantPassword string
		wantIP       string
	}{
		{
			relPath:     "SWTG118AS-v1.0-unmanaged.bin",
			wantSize:    0x80000,
			wantActive:  0x80000,
			wantKind:    ImageKindFullUnmanaged,
			wantOTPAlgo: OTPAlgoNone,
			wantChipID:  0x83730000,
			wantBaud:    9600,
			wantIP:      "192.168.2.1",
		},
		{
			relPath:      "SWTG118AS-v2.0.bin",
			wantSize:     0x200000,
			wantActive:   0x200000,
			wantKind:     ImageKindFullManaged,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoV1,
			wantChipID:   0x83730000,
			wantBaud:     57600,
			wantPassword: "Switch321",
			wantIP:       "10.10.1.34",
		},
		{
			relPath:      "SWTG115AS-v2.0.bin",
			wantSize:     0x400000,
			wantActive:   0x200000,
			wantKind:     ImageKindFullManaged,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoV1,
			wantChipID:   0x83720000,
			wantBaud:     57600,
			wantPassword: "Switch321",
			wantIP:       "192.168.2.1",
		},
		{
			relPath:      "SWTG018AS-A-v2.0.1.bin",
			wantSize:     0x200000,
			wantActive:   0x200000,
			wantKind:     ImageKindFullManaged,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoV2_1,
			wantChipID:   0x83730000,
			wantBaud:     57600,
			wantPassword: "Lx+2035&asp",
			wantIP:       "192.168.2.1",
		},
		{
			relPath:      "HRRF_V200.2.5_ZX310S-4T2XH_0422.bin",
			wantSize:     0x0EF5E8,
			wantActive:   0x0EF5E8,
			wantKind:     ImageKindUpdate,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoV2_1,
			wantChipID:   0x83720000,
			wantBaud:     57600,
			wantPassword: "Lx+2035&asp",
			wantIP:       "192.168.2.1",
		},
		{
			relPath:      "S25G2109F-240710EN-U.bin",
			wantSize:     0x0CEEC0,
			wantActive:   0x0CEEC0,
			wantKind:     ImageKindUpdate,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoSirivision,
			wantChipID:   0x83730000,
			wantBaud:     57600,
			wantIP:       "192.168.2.1",
		},
		{
			relPath:     "SWTG024AS-v2-RTL8372N.bin",
			wantSize:    0x80000,
			wantActive:  0x80000,
			wantKind:    ImageKindFullUnmanaged,
			wantOTPAlgo: OTPAlgoNone,
			wantChipID:  0x83720000,
			wantBaud:    9600,
			wantIP:      "192.168.2.1",
		},
		{
			relPath:      "Hasivo-PoE-e59d1282.bin",
			wantSize:     0x0E18B4,
			wantActive:   0x0E18B4,
			wantKind:     ImageKindUpdate,
			wantChecksum: true,
			wantOTPAlgo:  OTPAlgoV1,
			wantChipID:   0x83730000,
			wantBaud:     57600,
			wantPassword: "Hs2021cfgmg",
			wantIP:       "192.168.2.1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.relPath, func(t *testing.T) {
			fullPath := filepath.Join(dumpsRoot, tc.relPath)
			testfw.Require(t, fullPath)
			_, info, err := LoadReadOnly(fullPath)
			if err != nil {
				t.Fatalf("LoadReadOnly(%q) error: %v", fullPath, err)
			}
			if info.Size != tc.wantSize {
				t.Errorf("Size = 0x%x, want 0x%x", info.Size, tc.wantSize)
			}
			if info.ActiveFlashSize != tc.wantActive {
				t.Errorf("ActiveFlashSize = 0x%x, want 0x%x", info.ActiveFlashSize, tc.wantActive)
			}
			if info.Kind != tc.wantKind {
				t.Errorf("Kind = %v, want %v", info.Kind, tc.wantKind)
			}
			if info.ChecksumValid != tc.wantChecksum {
				t.Errorf("ChecksumValid = %v, want %v (header=%+v, compPayload=0x%08x)", info.ChecksumValid, tc.wantChecksum, info.Header, info.ComputedPayloadSum)
			}
			if info.OTPAlgo != tc.wantOTPAlgo {
				t.Errorf("OTPAlgo = %v, want %v", info.OTPAlgo, tc.wantOTPAlgo)
			}
			if info.ExpectedChipID != tc.wantChipID {
				t.Errorf("ExpectedChipID = 0x%08X, want 0x%08X", info.ExpectedChipID, tc.wantChipID)
			}
			if info.SerialBaud != tc.wantBaud {
				t.Errorf("SerialBaud = %d, want %d", info.SerialBaud, tc.wantBaud)
			}
			if info.SerialPassword != tc.wantPassword {
				t.Errorf("SerialPassword = %q, want %q", info.SerialPassword, tc.wantPassword)
			}
			if gotIP := info.IP.String(); gotIP != tc.wantIP {
				t.Errorf("IP = %q, want %q", gotIP, tc.wantIP)
			}
		})
	}
}

func TestPatchMAC(t *testing.T) {
	path := filepath.Join("..", "..", "firmwares", "SWTG118AS-v2.0.bin")
	testfw.Require(t, path)
	raw, info, err := LoadReadOnly(path)
	if err != nil {
		t.Fatalf("LoadReadOnly: %v", err)
	}
	img := bytes.Clone(raw)

	wantMAC, _ := net.ParseMAC("02:00:00:00:00:02")
	if err := PatchMAC(img, wantMAC); err != nil {
		t.Fatalf("PatchMAC: %v", err)
	}

	got, err := Inspect(img, info.Path)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !bytes.Equal(got.MAC, wantMAC) {
		t.Errorf("MAC = %s, want %s", got.MAC, wantMAC)
	}
	if !got.ChecksumValid {
		t.Error("patching MAC invalidated runtime checksum")
	}

	// Reject multicast and zero MACs.
	for _, bad := range []string{"01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"} {
		m, _ := net.ParseMAC(bad)
		if err := PatchMAC(img, m); err == nil {
			t.Errorf("PatchMAC(%s) succeeded, want error", bad)
		}
	}
}

// syntheticUpdate builds a size-byte standalone update image with a valid runtime header and no code.
func syntheticUpdate(size int) []byte {
	data := bytes.Repeat([]byte{0xFF}, size)
	hdr := RuntimeHeader{Magic: HeaderMagic, Length: uint32(size - HeaderLength), Reserved: HeaderReserved}.Encode()
	copy(data, hdr[:])
	if size >= UpdatePayloadBlock3Offset+HeaderLength {
		copy(data[UpdatePayloadBlock3Offset:], hdr[:])
	}
	return data
}

func TestExpandUpdateToFullRejectsOversizedImages(t *testing.T) {
	// The largest update whose block 3 still ends at the config region.
	fits := UpdatePayloadBlock3Offset + (ConfigMACOffset - FullPayloadBlock3Offset)

	full, _, err := ExpandUpdateToFull(syntheticUpdate(fits))
	if err != nil {
		t.Fatalf("update filling the image up to the config region: %v", err)
	}
	if len(full) != 0x200000 || !bytes.Equal(full[ConfigMACOffset:ConfigMACOffset+6], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}) {
		t.Fatalf("expanded image: %d bytes, MAC % X", len(full), full[ConfigMACOffset:ConfigMACOffset+6])
	}

	for _, tc := range []struct {
		name string
		size int
	}{
		{"one byte into the config region", fits + 1},
		{"past the end of the 2 MB image", 0x210000},
		{"shorter than its payload blocks", UpdatePayloadBlock2Offset},
	} {
		full, _, err := ExpandUpdateToFull(syntheticUpdate(tc.size))
		if err == nil || full != nil {
			t.Errorf("%s (%d bytes): err = %v, image = %d bytes; want an error and no image", tc.name, tc.size, err, len(full))
		}
	}
}
