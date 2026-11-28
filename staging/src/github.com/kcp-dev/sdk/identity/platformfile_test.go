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
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memoryFile is a platform log file kept in memory.
type memoryFile struct {
	// mu protects the fields: TestPlatformFile_Run reads the file from another goroutine.
	mu      sync.Mutex
	content []byte
	missing bool
	failure error
}

func (memory *memoryFile) open(string) (io.ReadCloser, error) {
	memory.mu.Lock()
	defer memory.mu.Unlock()
	if memory.failure != nil {
		return nil, memory.failure
	}
	if memory.missing {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(memory.content)), nil
}

// set stores the platform log as the content of the file.
func (memory *memoryFile) set(t *testing.T, log Log) {
	t.Helper()
	data, err := MarshalPlatformLog(log)
	require.NoError(t, err)
	memory.mu.Lock()
	defer memory.mu.Unlock()
	memory.content = data
	memory.missing = false
}

// newMemoryPlatformFile returns a platform file that reads from memory and counts its notifications.
func newMemoryPlatformFile(t *testing.T, memory *memoryFile) (*PlatformFile, *int) {
	t.Helper()
	file := &PlatformFile{
		path: "platform-log.json",
		open: memory.open,
	}
	_, err := file.Reload()
	require.NoError(t, err)
	notified := 0
	file.Subscribe(func() { notified++ })
	return file, &notified
}

func TestMarshalPlatformLog(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	log := newPlatformLog(t,
		certificationSeal(t, legacyHash, chain[0]),
		recoverySeal(t, legacyHash, newRecovery(t, chain[1], []byte{9}, nil)),
	)
	competing := newRotate(t, log.Events[2], platformSeed+3, []byte{66}, nil)
	honest := newRotate(t, log.Events[2], platformSeed+3, []byte{platformSeed + 4}, nil)
	log.Fork = sortedFork(t, honest, competing)

	data, err := MarshalPlatformLog(log)
	require.NoError(t, err)
	parsed, err := ParsePlatformLog(data)
	require.NoError(t, err)

	assert.Equal(t, log, parsed, "a platform log survives its file, fork evidence included")
	platform, err := VerifyPlatform(parsed)
	require.NoError(t, err)
	assert.True(t, platform.Forked)
	assert.Equal(t, int64(2), platform.sealCount)

	_, err = ParsePlatformLog([]byte("{"))
	require.Error(t, err)
}

func TestMergePlatform(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	log := newPlatformLog(t, certificationSeal(t, legacyHash, chain[0]))
	recovery := newRecovery(t, log.Events[1], []byte{9}, nil)

	merged := MergePlatform(Log{Events: []Event{log.Events[1], recovery, log.Events[0]}})
	assert.Equal(t, log, merged, "events in any order give the log; a recovery event is no event of a platform log")

	other := newInception(t, 60, []byte{61}, nil)
	_, err := VerifyPlatform(MergePlatform(log, Log{Events: []Event{other}}))
	require.ErrorIs(t, err, ErrBadFork, "two inception events are no platform log")
}

func TestPlatform_Contains(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	seal := certificationSeal(t, legacyHash, chain[0])
	short := newPlatform(t, seal)
	long := newPlatform(t, seal, seal)
	other, err := VerifyPlatform(Log{Events: []Event{newInception(t, 60, []byte{61}, nil)}})
	require.NoError(t, err)

	assert.True(t, long.Contains(short.Sequence, short.Head), "a longer log contains its prefix")
	assert.True(t, long.Contains(long.Sequence, long.Head))
	assert.False(t, short.Contains(long.Sequence, long.Head))
	assert.False(t, long.Contains(other.Sequence, other.Head), "another log is not contained")
	assert.True(t, long.Contains(0, ""), "a platform without a log is contained in every log")
	assert.True(t, Platform{}.Contains(0, ""))
	assert.False(t, Platform{}.Contains(short.Sequence, short.Head))

	digest, found := long.DigestAt(1)
	assert.True(t, found)
	assert.Equal(t, short.Head, digest)
	_, found = long.DigestAt(3)
	assert.False(t, found)
	_, found = long.DigestAt(-1)
	assert.False(t, found)
}

func TestPlatformFile_Reload(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	seal := certificationSeal(t, legacyHash, chain[0])
	one := newPlatformLog(t, seal)
	two := newPlatformLog(t, seal, seal)
	other := Log{Events: []Event{newInception(t, 60, []byte{61}, nil)}}

	t.Run("a file that does not exist yet is a platform without a log", func(t *testing.T) {
		t.Parallel()
		memory := &memoryFile{missing: true}
		file, notified := newMemoryPlatformFile(t, memory)
		assert.Empty(t, file.Platform().Head)

		memory.set(t, one)
		changed, err := file.Reload()
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, int64(1), file.Platform().Sequence)
		assert.Equal(t, 1, *notified)
	})

	t.Run("a longer file is taken into use, an unchanged file changes nothing", func(t *testing.T) {
		t.Parallel()
		memory := &memoryFile{}
		memory.set(t, one)
		file, notified := newMemoryPlatformFile(t, memory)

		changed, err := file.Reload()
		require.NoError(t, err)
		assert.False(t, changed)

		memory.set(t, two)
		changed, err = file.Reload()
		require.NoError(t, err)
		assert.True(t, changed)
		assert.Equal(t, int64(2), file.Platform().Sequence)
		assert.Len(t, file.Platform().certifications(legacyHash), 1)
		assert.Equal(t, 1, *notified)
	})

	// A8, S15: an older file would take recoveries and certifications back.
	t.Run("a shorter file, another log, an empty file and a removed file are refused", func(t *testing.T) {
		t.Parallel()
		memory := &memoryFile{}
		memory.set(t, two)
		file, notified := newMemoryPlatformFile(t, memory)

		for title, rollback := range map[string]func(){
			"shorter": func() { memory.set(t, one) },
			"another": func() { memory.set(t, other) },
			"empty":   func() { memory.content = []byte(`{"events":[]}`) },
			"removed": func() { memory.missing = true },
		} {
			rollback()
			_, err := file.Reload()
			require.ErrorIs(t, err, ErrPlatformRollback, title)
			require.ErrorIs(t, file.Err(), ErrPlatformRollback, title)
			assert.Equal(t, int64(2), file.Platform().Sequence, "the log in use stays: %s", title)
		}
		assert.Equal(t, 1, *notified, "subscribers hear once that the file is refused")

		memory.set(t, two)
		changed, err := file.Reload()
		require.NoError(t, err)
		assert.True(t, changed, "subscribers hear that the file is good again")
		require.NoError(t, file.Err())
	})

	t.Run("a file that does not verify is refused", func(t *testing.T) {
		t.Parallel()
		memory := &memoryFile{}
		memory.set(t, one)
		file, _ := newMemoryPlatformFile(t, memory)

		memory.content = []byte("not json")
		_, err := file.Reload()
		require.Error(t, err)
		assert.Equal(t, int64(1), file.Platform().Sequence)

		memory.failure = errors.New("permission denied")
		_, err = file.Reload()
		require.ErrorIs(t, err, memory.failure)
		assert.Equal(t, int64(1), file.Platform().Sequence)
	})

	// S14: a second event signed by a used platform key forks the platform log.
	t.Run("a fork in the log in use is taken into use: nothing sealed at or after it is applied", func(t *testing.T) {
		t.Parallel()
		memory := &memoryFile{}
		memory.set(t, two)
		file, _ := newMemoryPlatformFile(t, memory)
		require.Equal(t, int64(2), file.Platform().sealCount)

		stolen := newRotate(t, one.Events[1], platformSeed+2, []byte{66}, func(body *Rotate) {
			body.Seals = []Seal{certificationSeal(t, legacyHash, chain[1])}
		})
		memory.set(t, Log{Events: append(two.Events, stolen)})

		changed, err := file.Reload()
		require.NoError(t, err)
		assert.True(t, changed)
		platform := file.Platform()
		assert.True(t, platform.Forked)
		assert.Equal(t, int64(1), platform.Sequence, "the log in use ends before the fork")
		assert.Equal(t, int64(1), platform.sealCount, "the seal of the forked position is not applied any more")
	})
}

func TestNewPlatformFile(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	data, err := MarshalPlatformLog(newPlatformLog(t, certificationSeal(t, legacyHash, chain[0])))
	require.NoError(t, err)
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	require.NoError(t, os.WriteFile(good, data, 0o600))
	bad := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(bad, []byte("not json"), 0o600))

	file, err := NewPlatformFile(good)
	require.NoError(t, err)
	assert.Equal(t, int64(1), file.Platform().Sequence)

	file, err = NewPlatformFile("")
	require.NoError(t, err)
	assert.Empty(t, file.Platform().Head, "no file, no platform log")

	file, err = NewPlatformFile(filepath.Join(dir, "missing.json"))
	require.NoError(t, err)
	assert.Empty(t, file.Platform().Head, "the flag may be set before the log is created")

	_, err = NewPlatformFile(bad)
	require.Error(t, err, "a file that does not verify fails the start")
}

func TestPlatformFile_Run(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	memory := &memoryFile{missing: true}
	file, _ := newMemoryPlatformFile(t, memory)
	changed := make(chan struct{}, 1)
	file.Subscribe(func() { changed <- struct{}{} })

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		file.Run(ctx, time.Millisecond)
	}()

	memory.set(t, newPlatformLog(t, certificationSeal(t, legacyHash, chain[0])))
	<-changed
	assert.Equal(t, int64(1), file.Platform().Sequence)

	cancel()
	<-done
}
