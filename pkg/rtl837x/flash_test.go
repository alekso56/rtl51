package rtl837x

import (
	"testing"

	"github.com/brennoo/rtl51/pkg/mcs51"
)

// flashOp runs one flash controller command the way the firmware driver does.
func flashOp(s *SoC, tconf, cmd byte, addr uint32, data byte) {
	c := s.CPU
	c.SetRawSFR(SFR_FLASH_TCONF, tconf)
	c.SetRawSFR(SFR_FLASH_CMD, cmd)
	c.SetRawSFR(SFR_FLASH_ADDR0, byte(addr))
	c.SetRawSFR(SFR_FLASH_ADDR8, byte(addr>>8))
	c.SetRawSFR(SFR_FLASH_ADDR16, byte(addr>>16))
	c.SetRawSFR(SFR_FLASH_DATA0, data)
	c.WriteDirect(mcs51.SFR_P0, 0x04) // SFR_FLASH_EXEC GO
}

func TestFlashWritesNeedWriteEnable(t *testing.T) {
	const addr = 0x30000
	s := newLoopSoC(t)
	fc := s.Flash
	writeEnable := func() { flashOp(s, 0x18, SPICmdWriteEnable, 0, 0) }

	flashOp(s, 0x09, SPICmdPageProgram, addr, 0x11)
	if fc.Data[addr] != 0xFF {
		t.Fatalf("page program without WEL wrote 0x%02X", fc.Data[addr])
	}
	writeEnable()
	flashOp(s, 0x09, SPICmdPageProgram, addr, 0x11)
	if fc.Data[addr] != 0x11 || fc.StatusReg&0x02 != 0 {
		t.Fatalf("page program with WEL: data = 0x%02X, status = 0x%02X", fc.Data[addr], fc.StatusReg)
	}

	flashOp(s, 0x08, SPICmdSectorErase, addr, 0)
	if fc.Data[addr] != 0x11 {
		t.Fatal("sector erase without WEL erased flash")
	}
	writeEnable()
	flashOp(s, 0x08, SPICmdSectorErase, addr, 0)
	if fc.Data[addr] != 0xFF {
		t.Fatalf("sector erase with WEL left 0x%02X", fc.Data[addr])
	}

	flashOp(s, 0x19, SPICmdWriteStatus, 0, 0x7C)
	if fc.StatusReg != 0 {
		t.Fatalf("status write without WEL: 0x%02X", fc.StatusReg)
	}
	writeEnable()
	flashOp(s, 0x19, SPICmdWriteStatus, 0, 0x7C)
	if fc.StatusReg != 0x7C {
		t.Fatalf("status write with WEL = 0x%02X, want 0x7C", fc.StatusReg)
	}
}
