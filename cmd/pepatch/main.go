package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"time"
)

// pepatch sets PE64/PE32 OptionalHeader OperatingSystemVersion and SubsystemVersion to 6.2 (Windows Server 2012 / Win8+)
// so pure-Go binaries compiled by modern Go toolchains run cleanly on Windows Server 2012, 2012 R2, 2016, 2019, 2022, 2025, Win10, and Win11.
func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pepatch <exe-file> [exe-file...]")
		os.Exit(1)
	}
	for _, path := range os.Args[1:] {
		if err := patchPE(path, 6, 2); err != nil {
			fmt.Fprintf(os.Stderr, "pepatch %s failed: %v\n", path, err)
			os.Exit(1)
		}
		fmt.Printf("pepatch: %s -> NT %d.%d (Win2012/Win10/Win11+ compatible)\n", path, 6, 2)
	}
}

func patchPE(path string, major, minor uint16) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(data) < 0x100 || data[0] != 'M' || data[1] != 'Z' {
		return fmt.Errorf("not a valid MZ/PE executable")
	}
	peOffset := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if peOffset <= 0 || peOffset+24+96 > len(data) {
		return fmt.Errorf("invalid PE header offset")
	}
	if string(data[peOffset:peOffset+4]) != "PE\x00\x00" {
		return fmt.Errorf("missing PE signature")
	}
	optOffset := peOffset + 24
	// Offsets inside IMAGE_OPTIONAL_HEADER32 & IMAGE_OPTIONAL_HEADER64 are identical for fields 40..68:
	// +40: MajorOperatingSystemVersion (uint16)
	// +42: MinorOperatingSystemVersion (uint16)
	// +48: MajorSubsystemVersion (uint16)
	// +50: MinorSubsystemVersion (uint16)
	// +64: CheckSum (uint32) -> 0 (valid for standard user-mode Win32/Win64 executables)
	binary.LittleEndian.PutUint16(data[optOffset+40:optOffset+42], major)
	binary.LittleEndian.PutUint16(data[optOffset+42:optOffset+44], minor)
	binary.LittleEndian.PutUint16(data[optOffset+48:optOffset+50], major)
	binary.LittleEndian.PutUint16(data[optOffset+50:optOffset+52], minor)
	binary.LittleEndian.PutUint32(data[optOffset+64:optOffset+68], 0)
	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		if lastErr = os.WriteFile(path, data, 0755); lastErr == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return lastErr
}
