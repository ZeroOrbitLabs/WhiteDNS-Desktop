package main

import (
	"bufio"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitedns-desktop/internal/model"
)

// Streaming bounds for very large resolver scans (up to 15M inputs).
// The results file is authoritative; in-memory/UI state carries only a
// bounded sample plus exact counters, so RAM and UI payload stay flat
// regardless of input size.
const (
	scannerValidSampleLimit  = 1000
	scannerPathSampleLimit   = 64
	scannerEmitInterval      = time.Second
	scannerPersistInterval   = 2 * time.Second
	scannerChunkSize         = 8192
	scannerMaxInputResolvers = 15000000
)

// emitScannerState throttles progress emits to at most one per second
// while running; terminal states always emit immediately.
// emitScannerStateForce bypasses throttle for user-driven transitions.
func (a *App) emitScannerStateForce(state model.ScannerState) {
	a.scannerMu.Lock()
	a.scannerLastEmit = time.Now()
	a.scannerMu.Unlock()
	a.emit("scanner:state", state)
}
func (a *App) emitScannerState(state model.ScannerState) {
	if state.Status == model.ScannerRunning {
		a.scannerMu.Lock()
		if time.Since(a.scannerLastEmit) < scannerEmitInterval {
			if !a.scannerEmitPending {
				a.scannerEmitPending = true
				runID := a.scannerRunID
				time.AfterFunc(scannerEmitInterval, func() {
					a.scannerMu.Lock()
					a.scannerEmitPending = false
					if a.scannerRunID != runID || a.scannerState.Status != model.ScannerRunning {
						a.scannerMu.Unlock()
						return
					}
					latest := cloneScannerState(a.scannerState)
					a.scannerLastEmit = time.Now()
					a.scannerMu.Unlock()
					a.emit("scanner:state", latest)
				})
			}
			a.scannerMu.Unlock()
			return
		}
		a.scannerLastEmit = time.Now()
		a.scannerMu.Unlock()
	}
	a.emit("scanner:state", state)
}

// refreshScannerValidResolversIncrementalLocked reads only the bytes
// appended to the results file since the last refresh, instead of
// re-reading and re-deduplicating the whole file on every progress line.
func (a *App) refreshScannerValidResolversIncrementalLocked() error {
	if a.scannerRefreshing {
		return a.scannerValidSeenErr
	}
	// First touch may be refresh (progress line) rather than a valid
	// event: route it through ensure so seeding (sample reset and
	// crash-torn-line termination) always runs before any append.
	if a.scannerValidSeenSet == nil {
		if err := a.ensureScannerValidSeenLocked(); err != nil {
			return err
		}
	}
	a.scannerRefreshing = true
	defer func() { a.scannerRefreshing = false }()
	if strings.TrimSpace(a.scannerResultsPath) == "" {
		return nil
	}
	file, err := os.Open(a.scannerResultsPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < a.scannerResultsOffset {
		// File was reset/truncated; start over. A sticky dedup error
		// must survive this recovery path (fail visibly).
		stickyErr := a.scannerValidSeenErr
		a.scannerResultsOffset = 0
		a.scannerResultsPartial = ""
		a.resetScannerValidSeenLocked()
		a.scannerValidSeenErr = stickyErr
		a.scannerState.ValidResolvers = []string{}
	}
	if _, err := file.Seek(a.scannerResultsOffset, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(file, 64*1024)
	for {
		chunk, readErr := reader.ReadString('\n')
		a.scannerResultsOffset += int64(len(chunk))
		line := a.scannerResultsPartial + chunk
		if strings.HasSuffix(line, "\n") {
			a.scannerResultsPartial = ""
			resolver := strings.TrimSpace(line)
			if resolver != "" {
				a.noteScannerValidResolverLocked(resolver)
			}
		} else {
			a.scannerResultsPartial = line
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return readErr
		}
	}
	if count := a.scannerValidSeenCountLocked(); count > a.scannerState.Valid {
		a.scannerState.Valid = count
	}
	return a.scannerValidSeenErr
}

// Valid-resolver dedup is disk-backed (diskStringSet): exact, with O(1)
// memory regardless of valid count. The in-memory/UI state carries only a
// bounded sample plus the exact counter.
func (a *App) ensureScannerValidSeenLocked() error {
	if a.scannerValidSeenErr != nil {
		return a.scannerValidSeenErr
	}
	if a.scannerValidSeenSet != nil {
		return nil
	}
	dir := ""
	var estimatedEntries int64
	if strings.TrimSpace(a.scannerResultsPath) != "" {
		dir = filepath.Dir(a.scannerResultsPath)
		if a.scannerResultsOffset == 0 {
			if info, statErr := os.Stat(a.scannerResultsPath); statErr == nil {
				// ~12 bytes per resolver line; overestimating only
				// grows the sparse table file, never memory.
				estimatedEntries = info.Size() / 12
			}
		}
	}
	set, err := newDiskStringSetSized(dir, estimatedEntries)
	if err != nil {
		a.scannerValidSeenErr = err
		return err
	}
	a.scannerValidSeenSet = set
	// Seed from the existing results file before any new valid append, so
	// a resumed scan cannot re-append resolvers a previous session wrote.
	// Refresh notes into the set just created; the seeding flag prevents
	// recursion, and the sample is rebuilt from the file.
	if !a.scannerValidSeenSeeding && !a.scannerRefreshing && a.scannerResultsOffset == 0 && strings.TrimSpace(a.scannerResultsPath) != "" {
		info, statErr := os.Stat(a.scannerResultsPath)
		if statErr != nil && !os.IsNotExist(statErr) {
			a.scannerValidSeenErr = statErr
			return statErr
		}
		if statErr == nil && info.Size() > 0 {
			a.scannerValidSeenSeeding = true
			a.scannerState.ValidResolvers = []string{}
			seedErr := a.refreshScannerValidResolversIncrementalLocked()
			if seedErr == nil {
				seedErr = a.terminateScannerResultsPartialLocked()
			}
			a.scannerValidSeenSeeding = false
			if seedErr != nil {
				// Sticky: every later ensure/event must fail visibly
				// instead of silently dropping or duplicating results.
				a.scannerValidSeenErr = seedErr
				return seedErr
			}
			// Exact unique count from the seeded set replaces any
			// startup line-count estimate, including downward.
			a.scannerState.Valid = a.scannerValidSeenCountLocked()
		}
	}
	return nil
}

// terminateScannerResultsPartialLocked removes a crash-torn final line
// from a prior session's results file (no trailing newline). The partial
// is never noted: it may be a canonical prefix of a different resolver
// that was never validated. Truncating to the last complete line keeps
// the file exactly the set of validated resolvers.
func (a *App) terminateScannerResultsPartialLocked() error {
	if a.scannerResultsPartial == "" {
		return nil
	}
	size := a.scannerResultsOffset - int64(len(a.scannerResultsPartial))
	a.scannerResultsPartial = ""
	if size < 0 {
		size = 0
	}
	if err := os.Truncate(a.scannerResultsPath, size); err != nil {
		return err
	}
	a.scannerResultsOffset = size
	return nil
}

// closeScannerValidSeenIfTerminalLocked releases the disk-backed dedup
// set once a scan is no longer running. Its files live in the results
// directory; leaving handles open blocks deletion on Windows and leaks
// temp files for the app's lifetime. A later scan reseeds from the
// persisted results file.
func (a *App) closeScannerValidSeenIfTerminalLocked() {
	if a.scannerState.Status != model.ScannerRunning {
		a.resetScannerValidSeenLocked()
	}
}

func (a *App) resetScannerValidSeenLocked() {
	if a.scannerValidSeenSet != nil {
		a.scannerValidSeenSet.close()
		a.scannerValidSeenSet = nil
	}
	a.scannerValidSeenErr = nil
}

func (a *App) scannerValidSeenCountLocked() int {
	if a.scannerValidSeenSet == nil {
		return 0
	}
	return a.scannerValidSeenSet.count
}

// canonicalScannerResolverKey maps a resolver to its canonical identity
// (port 53 stripped, unmapped) for dedup, while the results file and UI
// sample keep the engine's raw form. Non-resolver garbage returns false.
func canonicalScannerResolverKey(resolver string) (string, bool) {
	resolvers, ok := scannerResolversFromToken(strings.TrimSpace(resolver))
	if !ok || len(resolvers) != 1 {
		return "", false
	}
	return resolvers[0], true
}

func (a *App) scannerValidAlreadySeenLocked(resolver string) bool {
	key, ok := canonicalScannerResolverKey(resolver)
	if !ok {
		return true // garbage is never appended or counted
	}
	if err := a.ensureScannerValidSeenLocked(); err != nil {
		// Fail closed: report as seen so nothing is appended twice; the
		// caller surfaces scannerValidSeenErr and fails the scan.
		return true
	}
	found, err := a.scannerValidSeenSet.contains(key)
	if err != nil {
		a.scannerValidSeenErr = err
		return true
	}
	return found
}

// noteScannerValidResolverLocked records one valid resolver in the
// disk-backed dedup set and keeps a bounded in-memory sample.
func (a *App) noteScannerValidResolverLocked(resolver string) bool {
	key, ok := canonicalScannerResolverKey(resolver)
	if !ok {
		return false // garbage line: never counted or sampled
	}
	if err := a.ensureScannerValidSeenLocked(); err != nil {
		return false
	}
	added, err := a.scannerValidSeenSet.add(key)
	if err != nil {
		a.scannerValidSeenErr = err
		return false
	}
	if !added {
		return false
	}
	if len(a.scannerState.ValidResolvers) < scannerValidSampleLimit {
		a.scannerState.ValidResolvers = append(a.scannerState.ValidResolvers, resolver)
	}
	if count := a.scannerValidSeenCountLocked(); count > a.scannerState.Valid {
		a.scannerState.Valid = count
	}
	return true
}

func capScannerSample(values []string, limit int) []string {
	if len(values) > limit {
		values = values[:limit]
	}
	return append([]string(nil), values...)
}

// scannerResolverCompactKey packs an IPv4 resolver (with optional port)
// into a uint64 dedup key, so a 15M-entry input does not need a
// string-keyed map. IPv6 resolvers fall back to a text map.
func scannerResolverCompactKey(resolver string) (uint64, bool) {
	host := resolver
	port := uint64(53)
	if ap, err := netip.ParseAddrPort(resolver); err == nil {
		host = ap.Addr().String()
		port = uint64(ap.Port())
		if !ap.Addr().Is4() {
			return 0, false
		}
		b := ap.Addr().As4()
		return uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | port, true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	return uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | port, true
}

// streamScannerInputChunks splits a normalized resolver file into bounded
// chunk files one at a time, invoking fn per chunk. Memory stays flat for
// inputs up to scannerMaxInputResolvers.
func streamScannerInputChunks(inputPath string, chunkSize int, fn func(chunkPath string, count int) error) error {
	source, err := os.Open(inputPath)
	if err != nil {
		return err
	}
	defer source.Close()
	dir := filepath.Dir(inputPath)
	reader := bufio.NewReaderSize(source, 64*1024)
	for {
		chunk, err := os.CreateTemp(dir, "scanner-chunk-*.resolvers")
		if err != nil {
			return err
		}
		chunkPath := chunk.Name()
		writer := bufio.NewWriterSize(chunk, 64*1024)
		count := 0
		for count < chunkSize {
			line, readErr := reader.ReadString('\n')
			if strings.TrimSpace(line) != "" {
				if _, writeErr := writer.WriteString(line); writeErr != nil {
					_ = chunk.Close()
					_ = os.Remove(chunkPath)
					return writeErr
				}
				count++
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				_ = chunk.Close()
				_ = os.Remove(chunkPath)
				return readErr
			}
		}
		if err := writer.Flush(); err != nil {
			_ = chunk.Close()
			_ = os.Remove(chunkPath)
			return err
		}
		if err := chunk.Close(); err != nil {
			_ = os.Remove(chunkPath)
			return err
		}
		if count == 0 {
			_ = os.Remove(chunkPath)
			return nil
		}
		runErr := fn(chunkPath, count)
		_ = os.Remove(chunkPath)
		if runErr != nil {
			return runErr
		}
	}
}
