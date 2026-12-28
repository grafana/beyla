// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package goexec // import "go.opentelemetry.io/obi/pkg/internal/goexec"

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"strings"

	"go.opentelemetry.io/obi/internal/goabi"
	"go.opentelemetry.io/obi/internal/goversion"
)

const (
	prefixNew        = "go:itab."
	prefixOld        = "go.itab."
	prefixLen        = len(prefixNew)
	maxGoTypeNameLen = 4096
)

func isITabEntry(sym string) bool {
	return strings.Contains(sym, prefixNew) || strings.Contains(sym, prefixOld)
}

func iTabType(sym string) string {
	if len(sym) <= prefixLen {
		return ""
	}
	parts := strings.Split(sym[prefixLen:], ",")
	if len(parts) < 2 {
		return ""
	}

	return parts[0]
}

func (in *inspection) findInterfaceImpls() (map[string]uint64, error) {
	ef := in.elf
	implementations := map[string]uint64{}
	symbols, err := ef.Symbols()
	if err != nil {
		if !errors.Is(err, elf.ErrNoSymbols) {
			return nil, fmt.Errorf("accessing symbols table: %w", err)
		}
	}
	for _, s := range symbols {
		// Name is in format: go:itab.*net/http.response,net/http.ResponseWriter or go.itab.*net/http.response,net/http.ResponseWriter on old versions
		if !isITabEntry(s.Name) {
			continue
		}
		iType := iTabType(s.Name)
		if iType != "" {
			implementations[iType] = s.Value
		}
	}

	versionString, _, err := getGoDetails(ef)
	if err != nil {
		return implementations, nil
	}
	targetVersion, err := goversion.Parse(versionString)
	if err != nil {
		return implementations, nil
	}
	if targetVersion.Compare(minGoRuntimeTypeMetadataVersion) < 0 {
		var missing []string
		for typeName := range legacyITabFirstMethods {
			if implementations[typeName] == 0 {
				missing = append(missing, typeName)
			}
		}
		if len(missing) == 0 {
			return implementations, nil
		}
		legacy, err := in.findLegacyITabs(missing)
		if err != nil {
			return nil, err
		}
		maps.Copy(implementations, legacy)
		return implementations, nil
	}

	moduleImplementations, err := in.moduledataInterfaceImpls()
	if err != nil {
		return nil, err
	}
	maps.Copy(implementations, moduleImplementations)
	return implementations, nil
}

// ITab.Hash, a copy of the concrete type's hash, follows Inter and Type in every Go version
const itabHashOffset = 16

var hashedITypes = []string{"*errors.errorString"}

func (in *inspection) itabHashes(itypes map[string]uint64) map[string]uint32 {
	hashes := map[string]uint32{}
	for _, typeName := range hashedITypes {
		itab, ok := itypes[typeName]
		if !ok || itab == 0 {
			continue
		}
		if hash, ok := readUint32(in.elf, itab+itabHashOffset); ok {
			hashes[typeName] = hash
		}
	}
	return hashes
}

// Legacy (< 1.27) stripped binaries retain .itablink and method names in .gopclntab, so the
// itabs of these types are found by the first method of the interface they implement.
var legacyITabFirstMethods = map[string]string{
	"*net.TCPConn":        "net.(*TCPConn).Close",
	"*errors.errorString": "errors.(*errorString).Error",
}

func (in *inspection) findLegacyITabs(typeNames []string) (map[string]uint64, error) {
	ef := in.elf
	links := ef.Section(".itablink")
	if links == nil {
		// a PIE link moves it into the relocated read-only data
		links = ef.Section(".data.rel.ro.itablink")
	}
	if links == nil || ef.Class != elf.ELFCLASS64 {
		return nil, nil
	}
	table, err := in.goSymbolTable()
	if err != nil {
		return nil, err
	}
	typeByMethodEntry := map[uint64]string{}
	for _, typeName := range typeNames {
		if method := table.LookupFunc(legacyITabFirstMethods[typeName]); method != nil {
			typeByMethodEntry[method.Entry] = typeName
		}
	}
	if len(typeByMethodEntry) == 0 {
		return nil, nil
	}

	const pointerSize = 8
	// Before Go 1.27, ITab.Fun follows Inter, Type, and the aligned Hash field.
	const methodOffset = 3 * pointerSize
	if links.Size%pointerSize != 0 {
		return nil, errors.New("truncated Go itab links")
	}
	relocs := buildRelocationInfo(ef)
	found := map[string]uint64{}
	concreteTypes := map[string]uint64{}
	for offset := uint64(0); offset < links.Size; offset += pointerSize {
		itab := resolveAddr(ef, links.Addr+offset, relocs)
		if itab == 0 {
			continue
		}
		typeName, ok := typeByMethodEntry[resolveAddr(ef, itab+methodOffset, relocs)]
		if !ok {
			continue
		}
		typeAddress := resolveAddr(ef, itab+pointerSize, relocs)
		if typeAddress == 0 {
			continue
		}
		if concreteType, seen := concreteTypes[typeName]; seen && concreteType != typeAddress {
			return nil, fmt.Errorf("ambiguous Go type %s", typeName)
		}
		found[typeName], concreteTypes[typeName] = itab, typeAddress
	}
	return found, nil
}

// moduledataInterfaceImpls reads the interface implementations from the itabs
// that runtime.moduledata lists.
func (in *inspection) moduledataInterfaceImpls() (map[string]uint64, error) {
	if in.elf.Class != elf.ELFCLASS64 {
		return nil, errors.New("go runtime metadata discovery only supports 64-bit ELF")
	}

	if in.elf.Section(".gopclntab") == nil {
		return nil, errors.New("no .gopclntab section")
	}

	runtimeABI, err := in.runtimeABI()
	if err != nil {
		return nil, err
	}
	mdoffs := runtimeABI.Moduledata
	metadata := runtimeABI.TypeMetadata
	if metadata == nil {
		return nil, errors.New("go runtime type metadata ABI is unavailable")
	}
	moduledata, err := in.moduledata()
	if err != nil {
		return nil, err
	}

	return readGoInterfaceImpls(in.elf, moduledata.addr, mdoffs, metadata, buildRelocationInfo(in.elf))
}

func readGoInterfaceImpls(
	ef *elf.File,
	moduledata uint64,
	mdoffs goabi.Moduledata,
	abi *goabi.TypeMetadata,
	relocs relocationInfo,
) (map[string]uint64, error) {
	types := resolveAddr(ef, moduledata+mdoffs.Types, relocs)
	typeDescLen := readAddr(ef, moduledata+mdoffs.TypeDescLen)
	itabOffset := readAddr(ef, moduledata+mdoffs.ITabOffset)
	itabSize := readAddr(ef, moduledata+mdoffs.ITabSize)
	if types == 0 || typeDescLen == 0 || itabOffset < typeDescLen || itabSize == 0 {
		return nil, errors.New("invalid Go runtime type metadata")
	}
	if itabOffset > ^uint64(0)-types || itabSize > ^uint64(0)-(types+itabOffset) {
		return nil, errors.New("go itab metadata overflows address space")
	}

	implementations := map[string]uint64{}
	itabAddr := types + itabOffset
	itabEnd := itabAddr + itabSize
	itabFuncEntrySize := abi.ITabFuncEntrySize()
	for itabAddr < itabEnd {
		if itabEnd-itabAddr < abi.ITabBaseSize {
			return nil, errors.New("truncated Go itab metadata")
		}

		interfaceType := resolveAddr(ef, itabAddr+abi.ITabInterOffset, relocs)
		concreteType := resolveAddr(ef, itabAddr+abi.ITabTypeOffset, relocs)
		firstMethod := resolveAddr(ef, itabAddr+abi.ITabFunOffset, relocs)
		if interfaceType == 0 || concreteType < types || concreteType >= types+itabOffset {
			return nil, errors.New("invalid Go itab entry")
		}

		typeName, err := goTypeName(ef, types, concreteType, abi)
		if err != nil {
			return nil, err
		}
		if typeName != "" {
			implementations[typeName] = itabAddr
		}

		itabEntrySize := abi.ITabBaseSize
		if firstMethod != 0 {
			methodCount := readAddr(ef, interfaceType+abi.InterfaceMethodCountOffset())
			if methodCount == 0 ||
				methodCount-1 > (itabEnd-itabAddr-itabEntrySize)/itabFuncEntrySize {
				return nil, errors.New("invalid Go itab method count")
			}
			itabEntrySize += (methodCount - 1) * itabFuncEntrySize
		}
		itabAddr += itabEntrySize
	}

	return implementations, nil
}

func goTypeName(ef *elf.File, types, typeAddr uint64, abi *goabi.TypeMetadata) (string, error) {
	typeHeader, err := readVirtualMemory(ef, typeAddr, abi.TypeHeaderSize())
	if err != nil {
		return "", fmt.Errorf("reading Go type descriptor: %w", err)
	}

	nameOffset := int32(ef.ByteOrder.Uint32(typeHeader[abi.TypeNameOffset:]))
	if nameOffset < 0 || uint64(nameOffset) > ^uint64(0)-types {
		return "", errors.New("invalid Go type name offset")
	}
	name, err := goTypeMetadataName(ef, types, nameOffset)
	if err != nil {
		return "", fmt.Errorf("reading Go type name: %w", err)
	}
	if typeHeader[abi.TypeTFlagOffset]&byte(abi.TFlagExtraStarMask) != 0 {
		name = strings.TrimPrefix(name, "*")
	}

	pkgPath, err := goTypePackagePath(ef, types, typeAddr, typeHeader, abi)
	if err != nil {
		return "", err
	}
	if pkgPath != "" {
		pointerPrefix := ""
		shortName := name
		if strings.HasPrefix(shortName, "*") {
			pointerPrefix = "*"
			shortName = strings.TrimPrefix(shortName, "*")
		}
		if dot := strings.IndexByte(shortName, '.'); dot >= 0 {
			shortName = shortName[dot+1:]
		}
		name = pointerPrefix + pkgPath + "." + shortName
	}
	return name, nil
}

func goTypePackagePath(
	ef *elf.File,
	types, typeAddr uint64,
	typeHeader []byte,
	abi *goabi.TypeMetadata,
) (string, error) {
	if typeHeader[abi.TypeTFlagOffset]&byte(abi.TFlagUncommonMask) == 0 {
		return "", nil
	}

	uncommonOffset := abi.UncommonTypeOffset(typeHeader[abi.TypeKindOffset])
	pkgPathBytes, err := readVirtualMemory(
		ef,
		typeAddr+uncommonOffset+abi.UncommonPkgPathOffset,
		abi.NameOffsetSize,
	)
	if err != nil {
		return "", fmt.Errorf("reading Go type package path offset: %w", err)
	}
	pkgPathOffset := int32(ef.ByteOrder.Uint32(pkgPathBytes))
	if pkgPathOffset == 0 {
		return "", nil
	}
	pkgPath, err := goTypeMetadataName(ef, types, pkgPathOffset)
	if err != nil {
		return "", fmt.Errorf("reading Go type package path: %w", err)
	}
	return pkgPath, nil
}

func goTypeMetadataName(ef *elf.File, types uint64, nameOffset int32) (string, error) {
	if nameOffset < 0 || uint64(nameOffset) > ^uint64(0)-types {
		return "", errors.New("invalid Go name offset")
	}
	nameAddr := types + uint64(nameOffset)
	nameHeader, err := readVirtualMemory(ef, nameAddr, 1+binary.MaxVarintLen64)
	if err != nil {
		return "", err
	}
	nameLen, varintLen := binary.Uvarint(nameHeader[1:])
	if varintLen <= 0 || nameLen > maxGoTypeNameLen {
		return "", errors.New("invalid Go name length")
	}
	nameBytes, err := readVirtualMemory(ef, nameAddr+1+uint64(varintLen), nameLen)
	if err != nil {
		return "", err
	}
	return string(nameBytes), nil
}

func readVirtualMemory(ef *elf.File, addr, size uint64) ([]byte, error) {
	return readVirtualMemoryWithFlags(ef, addr, size, 0)
}

// readVirtualMemoryWithFlags reads file-backed bytes from a load segment that
// includes all required permissions.
func readVirtualMemoryWithFlags(ef *elf.File, addr, size uint64, flags elf.ProgFlag) ([]byte, error) {
	return readVirtualMemoryWithPermissions(ef, addr, size, flags, 0)
}

// readVirtualMemoryWithPermissions selects a file-backed load segment with all
// required permissions and none of the forbidden permissions.
func readVirtualMemoryWithPermissions(ef *elf.File, addr, size uint64, required, forbidden elf.ProgFlag) ([]byte, error) {
	if size > uint64(^uint(0)>>1) || addr > ^uint64(0)-size {
		return nil, errors.New("invalid virtual memory range")
	}
	for _, prog := range ef.Progs {
		if prog.Type != elf.PT_LOAD || prog.Flags&required != required || prog.Flags&forbidden != 0 || addr < prog.Vaddr {
			continue
		}
		// Check the remaining file bytes without adding potentially overflowing
		// range ends. ReadAt also requires the offset to fit in a signed int64.
		offset := addr - prog.Vaddr
		if offset > prog.Filesz || size > prog.Filesz-offset || offset > uint64(1<<63-1) {
			continue
		}
		data := make([]byte, int(size))
		if _, err := prog.ReadAt(data, int64(offset)); err != nil {
			return nil, err
		}
		return data, nil
	}

	return nil, errors.New("virtual memory range is not file-backed")
}
