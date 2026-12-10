package installer

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sort"
)

const (
	payloadMagic         = "GOTELCFG"
	payloadVersion       = 1
	payloadFooterSize    = 8 + 4 + 8 + sha256.Size
	maxCompressedPayload = 1 << 20
	maxPayloadFile       = 1 << 20
	maxPayloadTotal      = 2 << 20
	maxPayloadStream     = maxPayloadTotal + tarOverhead
	tarOverhead          = 4096
)

const alloyEnvironmentName = "alloy.env"

var payloadFileNames = []string{"config.alloy", alloyEnvironmentName, "env.conf"}

type Payload struct {
	Files map[string][]byte
}

func (p *Payload) names() []string {
	names := make([]string, 0, len(p.Files))
	for name := range p.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func isPayloadFileName(name string) bool {
	return isOneOf(name, payloadFileNames)
}

func encodePayload(files map[string][]byte) ([]byte, error) {
	payload := &Payload{Files: files}
	if err := payload.validate(); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	compressor := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressor)
	for _, name := range payload.names() {
		header := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(files[name]))}
		if err := writer.WriteHeader(header); err != nil {
			return nil, err
		}
		if _, err := writer.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	if err := compressor.Close(); err != nil {
		return nil, err
	}
	if buffer.Len() > maxCompressedPayload {
		return nil, fmt.Errorf("payload exceeds %d bytes", maxCompressedPayload)
	}
	return buffer.Bytes(), nil
}

func (p *Payload) validate() error {
	if len(p.Files) == 0 {
		return fmt.Errorf("payload has no files")
	}
	total := 0
	for name, content := range p.Files {
		if !isPayloadFileName(name) {
			return fmt.Errorf("payload file %q is not one of %v", name, payloadFileNames)
		}
		if err := validatePayloadFile(name, content); err != nil {
			return err
		}
		total += len(content)
	}
	if total > maxPayloadTotal {
		return fmt.Errorf("payload files exceed %d bytes", maxPayloadTotal)
	}
	return nil
}

func validatePayloadFile(name string, content []byte) error {
	if len(content) > maxPayloadFile {
		return fmt.Errorf("payload file %s exceeds %d bytes", name, maxPayloadFile)
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return fmt.Errorf("payload file %s contains a NUL byte", name)
	}
	if name == alloyEnvironmentName {
		if _, err := parseEnvironmentFile(content); err != nil {
			return fmt.Errorf("payload file %s: %w", name, err)
		}
	}
	return nil
}

func payloadFooter(compressed []byte) []byte {
	return encodeFooter(payloadVersion, uint64(len(compressed)), sha256.Sum256(compressed))
}

func encodeFooter(version uint32, length uint64, digest [sha256.Size]byte) []byte {
	footer := make([]byte, 0, payloadFooterSize)
	footer = append(footer, payloadMagic...)
	footer = binary.BigEndian.AppendUint32(footer, version)
	footer = binary.BigEndian.AppendUint64(footer, length)
	return append(footer, digest[:]...)
}

func readPayload(file io.ReaderAt, size int64) (*Payload, int64, error) {
	footer, found, err := readFooter(file, size)
	if err != nil || !found {
		return nil, size, err
	}
	if footer.version != payloadVersion {
		return nil, 0, fmt.Errorf("unsupported payload version %d", footer.version)
	}
	if footer.length == 0 || footer.length > maxCompressedPayload || int64(footer.length) > size-payloadFooterSize {
		return nil, 0, fmt.Errorf("invalid payload length %d", footer.length)
	}
	start := size - payloadFooterSize - int64(footer.length)
	compressed := make([]byte, footer.length)
	if _, err := file.ReadAt(compressed, start); err != nil {
		return nil, 0, err
	}
	if sha256.Sum256(compressed) != footer.digest {
		return nil, 0, fmt.Errorf("payload checksum mismatch")
	}
	payload, err := parsePayload(compressed)
	return payload, start, err
}

type payloadFooterFields struct {
	version uint32
	length  uint64
	digest  [sha256.Size]byte
}

func readFooter(file io.ReaderAt, size int64) (payloadFooterFields, bool, error) {
	var fields payloadFooterFields
	if size < payloadFooterSize {
		return fields, false, nil
	}
	raw := make([]byte, payloadFooterSize)
	if _, err := file.ReadAt(raw, size-payloadFooterSize); err != nil {
		return fields, false, err
	}
	if string(raw[:len(payloadMagic)]) != payloadMagic {
		return fields, false, nil
	}
	fields.version = binary.BigEndian.Uint32(raw[8:12])
	fields.length = binary.BigEndian.Uint64(raw[12:20])
	copy(fields.digest[:], raw[20:])
	return fields, true, nil
}

func parsePayload(compressed []byte) (*Payload, error) {
	decompressor, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer decompressor.Close()
	limited := &io.LimitedReader{R: decompressor, N: maxPayloadStream + 1}
	reader := tar.NewReader(limited)
	files := map[string][]byte{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		content, err := readPayloadEntry(reader, header, files)
		if err != nil {
			return nil, err
		}
		files[header.Name] = content
	}
	if limited.N <= 0 {
		return nil, fmt.Errorf("payload is larger than %d bytes once decompressed", maxPayloadStream)
	}
	payload := &Payload{Files: files}
	return payload, payload.validate()
}

func readPayloadEntry(reader io.Reader, header *tar.Header, seen map[string][]byte) ([]byte, error) {
	if header.Typeflag != tar.TypeReg {
		return nil, fmt.Errorf("payload entry %q is not a regular file", header.Name)
	}
	if !isPayloadFileName(header.Name) {
		return nil, fmt.Errorf("payload file %q is not one of %v", header.Name, payloadFileNames)
	}
	if _, duplicate := seen[header.Name]; duplicate {
		return nil, fmt.Errorf("payload file %s appears twice", header.Name)
	}
	content, err := io.ReadAll(io.LimitReader(reader, maxPayloadFile+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxPayloadFile {
		return nil, fmt.Errorf("payload file %s exceeds %d bytes", header.Name, maxPayloadFile)
	}
	return content, nil
}
