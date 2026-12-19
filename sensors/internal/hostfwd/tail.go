// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

package hostfwd

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// MaxLine caps one telemetry record; longer lines are skipped.
const MaxLine = 256 << 10

// Follow reads JSON lines appended to path (Falco file_output, Tetragon export file) and calls
// fn for each complete line until ctx is done. It starts at the end of the file unless
// fromStart, waits for the file to appear, and reopens it after truncation or rotation.
func Follow(ctx context.Context, path string, fromStart bool, poll time.Duration, fn func([]byte)) error {
	var (
		f      *os.File
		rd     *bufio.Reader
		offset int64
		ino    os.FileInfo
	)
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	var partial []byte
	for {
		if f == nil {
			var err error
			f, err = os.Open(path) // #nosec G304 -- operator-configured telemetry file
			if err == nil {
				ino, _ = f.Stat()
				offset = 0
				if !fromStart && ino != nil {
					offset = ino.Size()
				}
				fromStart = true // after the first open, rotated files are read from the start
				if _, err = f.Seek(offset, io.SeekStart); err != nil {
					_ = f.Close()
					f = nil
				} else {
					rd = bufio.NewReaderSize(f, 64<<10)
					partial = partial[:0]
				}
			}
		}
		if f != nil {
			for {
				chunk, err := rd.ReadSlice('\n')
				offset += int64(len(chunk))
				if errors.Is(err, bufio.ErrBufferFull) {
					partial = append(partial, chunk...)
					if len(partial) > MaxLine {
						partial = partial[:0] // drop the oversized record
					}
					continue
				}
				if err != nil {
					partial = append(partial, chunk...)
					break
				}
				line := chunk
				if len(partial) > 0 {
					line = append(partial, chunk...)
					partial = partial[:0]
				}
				if len(line) <= MaxLine {
					fn(line)
				}
			}
			if st, err := os.Stat(path); err != nil || st.Size() < offset || (ino != nil && !os.SameFile(st, ino)) {
				_ = f.Close() // truncated, rotated or removed: reopen
				f = nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
}
