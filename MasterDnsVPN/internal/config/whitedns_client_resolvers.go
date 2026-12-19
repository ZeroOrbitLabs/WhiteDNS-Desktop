package config

// WhiteDNS streaming resolver loader preserved from local patches:
// bounded chunks so multi-million inputs never materialize in RAM.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func StreamClientResolvers(filename string, chunkSize int, fn func([]ResolverAddress) error) error {
	if chunkSize <= 0 {
		chunkSize = 8192
	}
	path, err := filepath.Abs(filename)
	if err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("resolver file not found: %s", path)
	}
	defer file.Close()
	chunk := make([]ResolverAddress, 0, chunkSize)
	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		err := fn(chunk)
		chunk = make([]ResolverAddress, 0, chunkSize)
		return err
	}
	scanner := bufio.NewScanner(bufio.NewReaderSize(file, 64*1024))
	scanner.Buffer(make([]byte, 1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		target, port, err := parseResolverEntry(line)
		if err != nil {
			continue
		}
		if !target.isPrefix {
			chunk = append(chunk, ResolverAddress{IP: target.addr.String(), Port: port})
		} else {
			usableHosts, ok := usableHostCount(target.prefix)
			if !ok || usableHosts > maxResolverHosts {
				continue
			}
			prefix := target.prefix.Masked()
			first, last := hostRange(prefix)
			if !first.IsValid() || !last.IsValid() {
				continue
			}
			for addr := first; ; addr = addr.Next() {
				chunk = append(chunk, ResolverAddress{IP: addr.String(), Port: port})
				if len(chunk) >= chunkSize {
					if err := flush(); err != nil {
						return err
					}
				}
				if addr == last {
					break
				}
			}
		}
		if len(chunk) >= chunkSize {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("failed to read resolver file %s: %w", path, err)
	}
	return flush()
}
