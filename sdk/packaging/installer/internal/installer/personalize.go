package installer

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func Personalize(executable *os.File, sourceDirectory, outputPath string) error {
	size, err := fileSize(executable)
	if err != nil {
		return err
	}
	_, originalLength, err := readPayload(executable, size)
	if err != nil {
		return err
	}
	files, err := readPayloadDirectory(sourceDirectory)
	if err != nil {
		return err
	}
	compressed, err := encodePayload(files)
	if err != nil {
		return err
	}
	if err := refuseSameFile(executable, outputPath); err != nil {
		return err
	}
	return writePersonalized(executable, originalLength, compressed, outputPath)
}

func fileSize(file *os.File) (int64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func readPayloadDirectory(directory string) (map[string][]byte, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		if !isPayloadFileName(entry.Name()) || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%s: only the regular files %v are allowed", entry.Name(), payloadFileNames)
		}
		content, err := readBounded(filepath.Join(directory, entry.Name()))
		if err != nil {
			return nil, err
		}
		files[entry.Name()] = content
	}
	return files, nil
}

func readBounded(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, maxPayloadFile+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxPayloadFile {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(path), maxPayloadFile)
	}
	return content, nil
}

func refuseSameFile(executable *os.File, outputPath string) error {
	executableInfo, err := executable.Stat()
	if err != nil {
		return err
	}
	outputInfo, err := os.Stat(outputPath)
	if err == nil && os.SameFile(executableInfo, outputInfo) {
		return fmt.Errorf("the output must not be the running executable")
	}
	return nil
}

func writePersonalized(executable *os.File, originalLength int64, compressed []byte, outputPath string) error {
	output, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	if err := copyPersonalized(output, executable, originalLength, compressed); err != nil {
		output.Close()
		return joinRemoval(err, outputPath)
	}
	if err := output.Close(); err != nil {
		return joinRemoval(err, outputPath)
	}
	return os.Chmod(outputPath, 0o700)
}

func copyPersonalized(output io.Writer, executable io.ReaderAt, originalLength int64, compressed []byte) error {
	if _, err := io.Copy(output, io.NewSectionReader(executable, 0, originalLength)); err != nil {
		return err
	}
	if _, err := output.Write(compressed); err != nil {
		return err
	}
	_, err := output.Write(payloadFooter(compressed))
	return err
}

func joinRemoval(failure error, path string) error {
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("%w; removing %s: %v", failure, path, err)
	}
	return failure
}
