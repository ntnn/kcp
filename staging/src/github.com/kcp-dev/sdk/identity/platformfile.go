/*
Copyright 2026 The kcp Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"
	"time"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

// maxPlatformFileBytes bounds what is read of a platform log file.
const maxPlatformFileBytes = 256 << 20

// ErrPlatformRollback is returned for a platform log file that neither
// extends the platform log in use nor shows a fork in it.
var ErrPlatformRollback = errors.New("platform log file does not extend the platform log in use")

// platformFileContent is the content of a platform log file.
type platformFileContent struct {
	Events []identityv1alpha1.Event `json:"events"`
}

// ParsePlatformLog decodes the content of a platform log file. The events may be
// in any order; two events at one position are returned as fork evidence.
func ParsePlatformLog(data []byte) (Log, error) {
	var content platformFileContent
	if err := json.Unmarshal(data, &content); err != nil {
		return Log{}, fmt.Errorf("decoding platform log: %w", err)
	}
	return MergePlatform(Log{Events: EventsFromAPI(content.Events)}), nil
}

// MarshalPlatformLog encodes a platform log, fork evidence included, as a platform log file.
func MarshalPlatformLog(log Log) ([]byte, error) {
	content := platformFileContent{Events: EventsToAPI(slices.Concat(log.Events, log.Fork))}
	data, err := json.MarshalIndent(content, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encoding platform log: %w", err)
	}
	return append(data, '\n'), nil
}

// PlatformFile keeps the platform log of a process current from a file.
// The file is distributed to every shard by the instance admin.
type PlatformFile struct {
	path string
	// open opens the file. It is a field so that tests need no file.
	open func(path string) (io.ReadCloser, error)

	// mu protects platform, err and subscribers.
	mu          sync.RWMutex
	platform    Platform
	err         error
	subscribers []func()
}

// NewPlatformFile loads the platform log from the file at path. An empty path
// and a file that does not exist yet both give a platform without a log.
// A file that exists must hold a platform log that verifies.
func NewPlatformFile(path string) (*PlatformFile, error) {
	file := &PlatformFile{
		path: path,
		open: func(path string) (io.ReadCloser, error) {
			return os.Open(path)
		},
	}
	if _, err := file.Reload(); err != nil {
		return nil, err
	}
	return file, nil
}

// Platform returns the platform log in use. A nil PlatformFile has none.
func (file *PlatformFile) Platform() Platform {
	if file == nil {
		return Platform{}
	}
	file.mu.RLock()
	defer file.mu.RUnlock()
	return file.platform
}

// Err tells why the file was not taken into use when it was last read, nil if it was.
func (file *PlatformFile) Err() error {
	if file == nil {
		return nil
	}
	file.mu.RLock()
	defer file.mu.RUnlock()
	return file.err
}

// Subscribe registers a function that is called after the platform log in use
// or the result of reading the file changed. A nil PlatformFile never changes.
func (file *PlatformFile) Subscribe(notify func()) {
	if file == nil {
		return
	}
	file.mu.Lock()
	defer file.mu.Unlock()
	file.subscribers = append(file.subscribers, notify)
}

// Run reads the file every interval until ctx is done and calls the subscribers on a change.
func (file *PlatformFile) Run(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// The error is kept for Err, the log in use stays.
			_, _ = file.Reload()
		}
	}
}

// Reload reads the file and takes its platform log into use when it extends the one
// in use, or shows a fork in it: nothing sealed at or after a fork is applied.
// Any other content is refused and the log in use stays; an older file would
// take recoveries and certifications back. It tells whether anything changed.
func (file *PlatformFile) Reload() (bool, error) {
	loaded, err := file.load()

	file.mu.Lock()
	current := file.platform
	if err == nil && !supersedes(loaded, current) {
		err = fmt.Errorf("%w: %s", ErrPlatformRollback, file.path)
	}
	// Subscribers hear of a file that starts or stops being refused, too.
	changed := (err == nil) != (file.err == nil)
	file.err = err
	if err == nil && (loaded.Head != current.Head || loaded.Forked != current.Forked) {
		file.platform = loaded
		changed = true
	}
	subscribers := slices.Clone(file.subscribers)
	file.mu.Unlock()

	if changed {
		for _, notify := range subscribers {
			notify()
		}
	}
	return changed, err
}

// load reads and verifies the platform log of the file.
func (file *PlatformFile) load() (Platform, error) {
	if file.path == "" {
		return Platform{}, nil
	}
	reader, err := file.open(file.path)
	if errors.Is(err, fs.ErrNotExist) {
		return Platform{}, nil
	}
	if err != nil {
		return Platform{}, fmt.Errorf("opening platform log file: %w", err)
	}
	defer reader.Close()

	data, err := io.ReadAll(io.LimitReader(reader, maxPlatformFileBytes+1))
	if err != nil {
		return Platform{}, fmt.Errorf("reading platform log file %s: %w", file.path, err)
	}
	if len(data) > maxPlatformFileBytes {
		return Platform{}, fmt.Errorf("reading platform log file %s: %w: more than %d bytes", file.path, ErrLimit, maxPlatformFileBytes)
	}
	log, err := ParsePlatformLog(data)
	if err != nil {
		return Platform{}, fmt.Errorf("platform log file %s: %w", file.path, err)
	}
	if len(log.Events) == 0 && len(log.Fork) == 0 {
		return Platform{}, nil
	}
	platform, err := VerifyPlatform(log)
	if err != nil {
		return Platform{}, fmt.Errorf("platform log file %s: %w", file.path, err)
	}
	return platform, nil
}

// supersedes tells whether the platform log loaded may replace the one in use:
// it contains the log in use, or it is a forked prefix of it.
func supersedes(loaded, current Platform) bool {
	if loaded.Contains(current.Sequence, current.Head) {
		return true
	}
	return loaded.Forked && current.Contains(loaded.Sequence, loaded.Head)
}
