package main

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"time"
)

// diskStringSet is an exact, disk-backed string set used for scanner
// valid-resolver deduplication. Memory use is O(1) regardless of how many
// valid resolvers are recorded: an open-addressing hash table lives in a
// file (24-byte slots) and the strings themselves are appended to a second
// file; hash collisions are resolved by exact string comparison, so there
// are no false positives. The table doubles (streaming rehash) at 70% load.
const (
	diskSetSlotSize    = 24
	diskSetInitialCap  = 1024
	diskSetFilePattern = "scanner-valid-seen-*"
)

type diskStringSet struct {
	dir         string
	ownDir      bool
	tablePath   string
	stringsPath string
	table       *os.File
	strings     *os.File
	capSlots    uint64
	count       int
	stringsSize int64
}

func newDiskStringSet(dir string) (*diskStringSet, error) {
	return newDiskStringSetSized(dir, 0)
}

// newDiskStringSetSized pre-sizes the table for an estimated entry count
// so seeding a large results file does not pay repeated rehashes.
func newDiskStringSetSized(dir string, estimatedEntries int64) (*diskStringSet, error) {
	ownDir := false
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "whitedns-valid-seen-")
		if err != nil {
			return nil, err
		}
		ownDir = true
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	// Reclaim crash orphans older than 7 days only: a live instance may
	// share the directory, and its files are written far more recently
	// than that during any scan.
	sweepStaleScannerTempFiles(dir, diskSetFilePattern)
	table, err := os.CreateTemp(dir, diskSetFilePattern+".table")
	if err != nil {
		return nil, err
	}
	stringsFile, err := os.CreateTemp(dir, diskSetFilePattern+".strings")
	if err != nil {
		_ = table.Close()
		_ = os.Remove(table.Name())
		return nil, err
	}
	capSlots := uint64(diskSetInitialCap)
	for estimatedEntries > 0 && uint64(estimatedEntries)*10 > capSlots*7 {
		capSlots *= 2
	}
	set := &diskStringSet{
		dir:         dir,
		ownDir:      ownDir,
		tablePath:   table.Name(),
		stringsPath: stringsFile.Name(),
		table:       table,
		strings:     stringsFile,
		capSlots:    capSlots,
	}
	if err := table.Truncate(int64(set.capSlots) * diskSetSlotSize); err != nil {
		set.close()
		return nil, err
	}
	return set, nil
}

func diskSetHash(value string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(value))
	x := h.Sum64()
	// splitmix64 finalizer for uniform low bits (table index uses low bits).
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

type diskSetSlot struct {
	hash   uint64
	offset uint64
	length uint32
	state  uint32 // 0 empty, 1 occupied
}

func (s *diskStringSet) readSlot(index uint64) (diskSetSlot, error) {
	var raw [diskSetSlotSize]byte
	if _, err := s.table.ReadAt(raw[:], int64(index)*diskSetSlotSize); err != nil {
		return diskSetSlot{}, err
	}
	return diskSetSlot{
		hash:   binary.LittleEndian.Uint64(raw[0:8]),
		offset: binary.LittleEndian.Uint64(raw[8:16]),
		length: binary.LittleEndian.Uint32(raw[16:20]),
		state:  binary.LittleEndian.Uint32(raw[20:24]),
	}, nil
}

func (s *diskStringSet) writeSlot(index uint64, slot diskSetSlot) error {
	var raw [diskSetSlotSize]byte
	binary.LittleEndian.PutUint64(raw[0:8], slot.hash)
	binary.LittleEndian.PutUint64(raw[8:16], slot.offset)
	binary.LittleEndian.PutUint32(raw[16:20], slot.length)
	binary.LittleEndian.PutUint32(raw[20:24], slot.state)
	_, err := s.table.WriteAt(raw[:], int64(index)*diskSetSlotSize)
	return err
}

// probe returns the slot index for value and whether it is present. When
// absent, the index is the empty slot where it would be inserted.
func (s *diskStringSet) probe(value string, hash uint64) (uint64, bool, error) {
	mask := s.capSlots - 1
	index := hash & mask
	for {
		slot, err := s.readSlot(index)
		if err != nil {
			return 0, false, err
		}
		if slot.state == 0 {
			return index, false, nil
		}
		if slot.hash == hash && int(slot.length) == len(value) {
			stored := make([]byte, slot.length)
			if _, err := s.strings.ReadAt(stored, int64(slot.offset)); err != nil {
				return 0, false, err
			}
			if string(stored) == value {
				return index, true, nil
			}
		}
		index = (index + 1) & mask
	}
}

func (s *diskStringSet) contains(value string) (bool, error) {
	_, found, err := s.probe(value, diskSetHash(value))
	return found, err
}

// add inserts value and reports whether it was newly added.
func (s *diskStringSet) add(value string) (bool, error) {
	hash := diskSetHash(value)
	index, found, err := s.probe(value, hash)
	if err != nil || found {
		return false, err
	}
	if uint64(s.count+1)*10 > s.capSlots*7 {
		if err := s.grow(); err != nil {
			return false, err
		}
		index, found, err = s.probe(value, hash)
		if err != nil || found {
			return false, err
		}
	}
	offset := s.stringsSize
	if _, err := s.strings.WriteAt([]byte(value), offset); err != nil {
		return false, err
	}
	s.stringsSize += int64(len(value))
	if err := s.writeSlot(index, diskSetSlot{
		hash:   hash,
		offset: uint64(offset),
		length: uint32(len(value)),
		state:  1,
	}); err != nil {
		return false, err
	}
	s.count++
	return true, nil
}

func (s *diskStringSet) grow() error {
	newCap := s.capSlots * 2
	newTable, err := os.CreateTemp(s.dir, diskSetFilePattern+".table")
	if err != nil {
		return err
	}
	newPath := newTable.Name()
	fail := func(err error) error {
		_ = newTable.Close()
		_ = os.Remove(newPath)
		return err
	}
	if err := newTable.Truncate(int64(newCap) * diskSetSlotSize); err != nil {
		return fail(err)
	}
	readSlotAt := func(file *os.File, index uint64) (diskSetSlot, error) {
		var raw [diskSetSlotSize]byte
		if _, err := file.ReadAt(raw[:], int64(index)*diskSetSlotSize); err != nil {
			return diskSetSlot{}, err
		}
		return diskSetSlot{
			hash:   binary.LittleEndian.Uint64(raw[0:8]),
			offset: binary.LittleEndian.Uint64(raw[8:16]),
			length: binary.LittleEndian.Uint32(raw[16:20]),
			state:  binary.LittleEndian.Uint32(raw[20:24]),
		}, nil
	}
	// Stream the old table sequentially in bounded chunks and reinsert
	// into the new table. s.* still points at the old, consistent table
	// until the rehash fully succeeds.
	const chunkSlots = 8192
	raw := make([]byte, chunkSlots*diskSetSlotSize)
	for base := uint64(0); base < s.capSlots; base += chunkSlots {
		n := chunkSlots
		if base+uint64(n) > s.capSlots {
			n = int(s.capSlots - base)
		}
		read, err := s.table.ReadAt(raw[:n*diskSetSlotSize], int64(base)*diskSetSlotSize)
		if err != nil || read != n*diskSetSlotSize {
			return fail(fmt.Errorf("rehash valid-seen set: short read %d/%d: %w", read, n*diskSetSlotSize, err))
		}
		for i := 0; i < n; i++ {
			slotRaw := raw[i*diskSetSlotSize : (i+1)*diskSetSlotSize]
			slot := diskSetSlot{
				hash:   binary.LittleEndian.Uint64(slotRaw[0:8]),
				offset: binary.LittleEndian.Uint64(slotRaw[8:16]),
				length: binary.LittleEndian.Uint32(slotRaw[16:20]),
				state:  binary.LittleEndian.Uint32(slotRaw[20:24]),
			}
			if slot.state == 0 {
				continue
			}
			mask := newCap - 1
			index := slot.hash & mask
			for {
				existing, err := readSlotAt(newTable, index)
				if err != nil {
					return fail(err)
				}
				if existing.state == 0 {
					break
				}
				index = (index + 1) & mask
			}
			var out [diskSetSlotSize]byte
			binary.LittleEndian.PutUint64(out[0:8], slot.hash)
			binary.LittleEndian.PutUint64(out[8:16], slot.offset)
			binary.LittleEndian.PutUint32(out[16:20], slot.length)
			binary.LittleEndian.PutUint32(out[20:24], slot.state)
			if _, err := newTable.WriteAt(out[:], int64(index)*diskSetSlotSize); err != nil {
				return fail(err)
			}
		}
	}
	oldTable, oldPath := s.table, s.tablePath
	s.table, s.tablePath, s.capSlots = newTable, newPath, newCap
	_ = oldTable.Close()
	_ = os.Remove(oldPath)
	return nil
}

func (s *diskStringSet) close() {
	if s.table != nil {
		_ = s.table.Close()
		_ = os.Remove(s.tablePath)
		s.table = nil
	}
	if s.strings != nil {
		_ = s.strings.Close()
		_ = os.Remove(s.stringsPath)
		s.strings = nil
	}
	if s.ownDir {
		_ = os.Remove(s.dir)
		s.ownDir = false
	}
}

// sweepStaleScannerTempFiles removes temp files matching pattern in dir
// whose modification time is over 7 days old (crash orphans). Recent files
// are never touched, so a concurrent live instance is safe.
func sweepStaleScannerTempFiles(dir string, pattern string) {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	for _, path := range matches {
		if info, err := os.Stat(path); err == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(path)
		}
	}
}
