package main

import (
	"bufio"
	"container/heap"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// External (disk-backed) deduplication for scanner inputs up to
// scannerMaxInputResolvers. Memory is bounded by the sort-run buffer and
// the merge fan-in, never by the number of unique resolvers: records are
// sorted in bounded runs on disk, merged with a bounded heap, deduplicated
// keeping the first occurrence, then re-sorted by sequence number so the
// output preserves first-seen order exactly.
const (
	externalDedupRunRecords = 131072
	externalDedupMergeFanIn = 64
)

type dedupRecord struct {
	seq      uint64
	resolver string
}

func dedupLessByResolver(a, b dedupRecord) bool {
	if a.resolver != b.resolver {
		return a.resolver < b.resolver
	}
	return a.seq < b.seq
}

func dedupLessBySeq(a, b dedupRecord) bool { return a.seq < b.seq }

// externalDedupWrite consumes resolvers from produce (in first-seen order),
// writes each unique resolver once to w in first-seen order, and returns
// the unique and duplicate counts. If maxUnique > 0 and the unique count
// would exceed it, it returns an error and w may contain partial output;
// callers must discard w in that case (normalize writes to a temp file).
func externalDedupWrite(w io.Writer, workDir string, maxUnique int, produce func(emit func(string) error) error) (unique int, duplicates int, err error) {
	var seq uint64
	var emitted uint64
	runs, cleanup, err := externalSortRuns(workDir, dedupLessByResolver, true, func(emit func(dedupRecord) error) error {
		return produce(func(resolver string) error {
			seq++
			emitted++
			// Disk guard: unique cap is enforced at merge, but an input
			// with unbounded duplicates must not fill the disk first.
			// 16x the unique cap leaves ample room for duplicate-heavy
			// legitimate lists (240M emitted at the 15M cap), and
			// run-local dedup keeps transient disk far below that.
			if maxUnique > 0 && emitted > uint64(maxUnique)*16 {
				return fmt.Errorf("scanner input has too many duplicate entries (over %d)", uint64(maxUnique)*16)
			}
			return emit(dedupRecord{seq: seq, resolver: resolver})
		})
	})
	if err != nil {
		return 0, 0, err
	}
	defer cleanup()

	// Merge by resolver, deduplicate keeping the lowest seq, and write the
	// surviving records to an intermediate file for the order-restoring sort.
	intermediate, err := os.CreateTemp(workDir, "scanner-dedup-unique-*.records")
	if err != nil {
		return 0, 0, err
	}
	intermediatePath := intermediate.Name()
	defer os.Remove(intermediatePath)
	iw := bufio.NewWriterSize(intermediate, 1<<20)
	var last string
	haveLast := false
	mergeErr := externalMergeRuns(runs, dedupLessByResolver, true, func(rec dedupRecord) error {
		if haveLast && rec.resolver == last {
			return nil
		}
		haveLast = true
		last = rec.resolver
		unique++
		if maxUnique > 0 && unique > maxUnique {
			return fmt.Errorf("scanner input exceeds %d resolvers", maxUnique)
		}
		return writeDedupRecord(iw, rec)
	})
	if mergeErr == nil {
		mergeErr = iw.Flush()
	}
	if closeErr := intermediate.Close(); mergeErr == nil {
		mergeErr = closeErr
	}
	if mergeErr != nil {
		return 0, 0, mergeErr
	}
	duplicates = int(emitted) - unique

	// Re-sort survivors by seq to restore first-seen order, streaming the
	// final resolver lines to w.
	orderRuns, orderCleanup, err := externalSortRuns(workDir, dedupLessBySeq, false, func(emit func(dedupRecord) error) error {
		return readDedupRecords(intermediatePath, emit)
	})
	if err != nil {
		return 0, 0, err
	}
	defer orderCleanup()
	out := bufio.NewWriterSize(w, 1<<20)
	if err := externalMergeRuns(orderRuns, dedupLessBySeq, false, func(rec dedupRecord) error {
		_, writeErr := out.WriteString(rec.resolver + "\n")
		return writeErr
	}); err != nil {
		return 0, 0, err
	}
	if err := out.Flush(); err != nil {
		return 0, 0, err
	}
	return unique, duplicates, nil
}

// externalSortRuns reads records from produce into bounded sorted run files.
func externalSortRuns(workDir string, less func(a, b dedupRecord) bool, dedupInRun bool, produce func(emit func(dedupRecord) error) error) (runs []string, cleanup func(), err error) {
	cleanup = func() {
		for _, path := range runs {
			_ = os.Remove(path)
		}
	}
	buffer := make([]dedupRecord, 0, externalDedupRunRecords)
	flush := func() error {
		if len(buffer) == 0 {
			return nil
		}
		sort.Slice(buffer, func(i, j int) bool { return less(buffer[i], buffer[j]) })
		if dedupInRun {
			// Drop duplicates inside the run (sorted by resolver, seq, so
			// the first of each group has the lowest seq). This bounds
			// transient disk by unique-per-run instead of emitted count
			// for duplicate-heavy inputs such as overlapping CIDRs.
			kept := buffer[:0]
			for _, rec := range buffer {
				if len(kept) > 0 && kept[len(kept)-1].resolver == rec.resolver {
					continue
				}
				kept = append(kept, rec)
			}
			buffer = kept
		}
		file, createErr := os.CreateTemp(workDir, "scanner-dedup-run-*.records")
		if createErr != nil {
			return createErr
		}
		path := file.Name()
		writer := bufio.NewWriterSize(file, 1<<20)
		for _, rec := range buffer {
			if writeErr := writeDedupRecord(writer, rec); writeErr != nil {
				_ = file.Close()
				_ = os.Remove(path)
				return writeErr
			}
		}
		if flushErr := writer.Flush(); flushErr != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return flushErr
		}
		if closeErr := file.Close(); closeErr != nil {
			_ = os.Remove(path)
			return closeErr
		}
		runs = append(runs, path)
		buffer = buffer[:0]
		return nil
	}
	produceErr := produce(func(rec dedupRecord) error {
		buffer = append(buffer, rec)
		if len(buffer) >= externalDedupRunRecords {
			return flush()
		}
		return nil
	})
	if produceErr == nil {
		produceErr = flush()
	}
	if produceErr != nil {
		cleanup()
		return nil, func() {}, produceErr
	}
	return runs, cleanup, nil
}

type dedupMergeItem struct {
	rec dedupRecord
	src int
}

type dedupMergeHeap struct {
	items []dedupMergeItem
	less  func(a, b dedupRecord) bool
}

func (h *dedupMergeHeap) Len() int { return len(h.items) }
func (h *dedupMergeHeap) Less(i, j int) bool {
	if h.less(h.items[i].rec, h.items[j].rec) {
		return true
	}
	if h.less(h.items[j].rec, h.items[i].rec) {
		return false
	}
	return h.items[i].src < h.items[j].src
}
func (h *dedupMergeHeap) Swap(i, j int)      { h.items[i], h.items[j] = h.items[j], h.items[i] }
func (h *dedupMergeHeap) Push(x interface{}) { h.items = append(h.items, x.(dedupMergeItem)) }
func (h *dedupMergeHeap) Pop() interface{} {
	old := h.items
	item := old[len(old)-1]
	h.items = old[:len(old)-1]
	return item
}

// externalMergeRuns merges sorted run files, in passes of at most
// externalDedupMergeFanIn runs, streaming the final order to emit.
func externalMergeRuns(runs []string, less func(a, b dedupRecord) bool, dedup bool, emit func(dedupRecord) error) error {
	if len(runs) == 0 {
		return nil
	}
	workDir := filepath.Dir(runs[0])
	current := append([]string(nil), runs...)
	var intermediates []string
	defer func() {
		for _, path := range intermediates {
			_ = os.Remove(path)
		}
	}()
	for len(current) > externalDedupMergeFanIn {
		var next []string
		for start := 0; start < len(current); start += externalDedupMergeFanIn {
			end := start + externalDedupMergeFanIn
			if end > len(current) {
				end = len(current)
			}
			file, err := os.CreateTemp(workDir, "scanner-dedup-merge-*.records")
			if err != nil {
				return err
			}
			path := file.Name()
			intermediates = append(intermediates, path)
			writer := bufio.NewWriterSize(file, 1<<20)
			var lastMerged string
			haveMerged := false
			mergeErr := mergeDedupRunGroup(current[start:end], less, func(rec dedupRecord) error {
				if dedup {
					// Sorted by resolver, seq: first of each group wins.
					// Dropping duplicates in intermediate passes bounds
					// transient disk for duplicate-heavy inputs.
					if haveMerged && rec.resolver == lastMerged {
						return nil
					}
					haveMerged = true
					lastMerged = rec.resolver
				}
				return writeDedupRecord(writer, rec)
			})
			if mergeErr == nil {
				mergeErr = writer.Flush()
			}
			if closeErr := file.Close(); mergeErr == nil {
				mergeErr = closeErr
			}
			if mergeErr != nil {
				return mergeErr
			}
			next = append(next, path)
		}
		// Consumed runs are dead weight; remove them before the next pass.
		for _, path := range current {
			_ = os.Remove(path)
		}
		current = next
	}
	return mergeDedupRunGroup(current, less, emit)
}

func mergeDedupRunGroup(runs []string, less func(a, b dedupRecord) bool, emit func(dedupRecord) error) error {
	type source struct {
		file    *os.File
		scanner *bufio.Scanner
	}
	sources := make([]*source, 0, len(runs))
	defer func() {
		for _, src := range sources {
			_ = src.file.Close()
		}
	}()
	next := func(src *source) (dedupRecord, bool, error) {
		if !src.scanner.Scan() {
			return dedupRecord{}, false, src.scanner.Err()
		}
		rec, err := parseDedupRecord(src.scanner.Text())
		return rec, err == nil, err
	}
	mergeHeap := &dedupMergeHeap{less: less}
	for idx, path := range runs {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		src := &source{file: file, scanner: bufio.NewScanner(file)}
		src.scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		sources = append(sources, src)
		rec, ok, err := next(src)
		if err != nil {
			return err
		}
		if ok {
			heap.Push(mergeHeap, dedupMergeItem{rec: rec, src: idx})
		}
	}
	for mergeHeap.Len() > 0 {
		item := heap.Pop(mergeHeap).(dedupMergeItem)
		if err := emit(item.rec); err != nil {
			return err
		}
		rec, ok, err := next(sources[item.src])
		if err != nil {
			return err
		}
		if ok {
			heap.Push(mergeHeap, dedupMergeItem{rec: rec, src: item.src})
		}
	}
	return nil
}

func writeDedupRecord(writer *bufio.Writer, rec dedupRecord) error {
	if _, err := writer.WriteString(strconv.FormatUint(rec.seq, 10)); err != nil {
		return err
	}
	if err := writer.WriteByte('\t'); err != nil {
		return err
	}
	if _, err := writer.WriteString(rec.resolver); err != nil {
		return err
	}
	return writer.WriteByte('\n')
}

func parseDedupRecord(line string) (dedupRecord, error) {
	seqText, resolver, ok := strings.Cut(line, "\t")
	if !ok {
		return dedupRecord{}, fmt.Errorf("corrupt dedup record")
	}
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil {
		return dedupRecord{}, fmt.Errorf("corrupt dedup record: %w", err)
	}
	return dedupRecord{seq: seq, resolver: resolver}, nil
}

func readDedupRecords(path string, emit func(dedupRecord) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		rec, err := parseDedupRecord(scanner.Text())
		if err != nil {
			return err
		}
		if err := emit(rec); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// summarizeResolverFileSample streams a resolver file once, returning a
// bounded distinct sample and the total line count. It deliberately does
// not run a full external dedup: startup recovery must stay fast even for
// a 15M-line results file. The results file is written deduplicated by
// the disk-backed valid-seen set, so line count equals unique count except
// for a possible crash-window duplicate; the exact count is re-established
// when the valid-seen set seeds from the file on first scan touch.
func summarizeResolverFileSample(path string, sampleLimit int) ([]string, int, error) {
	if strings.TrimSpace(path) == "" {
		return nil, 0, nil
	}
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	defer file.Close()
	sample := []string{}
	seenSample := map[string]struct{}{}
	count := 0
	reader := bufio.NewReaderSize(file, 64*1024)
	for {
		chunk, readErr := reader.ReadString('\n')
		// Only newline-terminated lines count: an unterminated tail is a
		// crash-torn line and may be a canonical prefix of a resolver
		// that was never validated.
		if strings.HasSuffix(chunk, "\n") {
			resolver := strings.TrimSpace(chunk)
			if resolver != "" {
				if key, ok := canonicalScannerResolverKey(resolver); ok {
					count++
					if len(sample) < sampleLimit {
						if _, exists := seenSample[key]; !exists {
							seenSample[key] = struct{}{}
							sample = append(sample, resolver)
						}
					}
				}
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return nil, 0, readErr
		}
	}
	return sample, count, nil
}
