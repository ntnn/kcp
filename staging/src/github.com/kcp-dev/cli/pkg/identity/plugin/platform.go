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

package plugin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/sdk/identity"
)

const (
	// privateFileMode is the mode of the platform key file.
	privateFileMode = 0o600
	// publicFileMode is the mode of the platform log file. The log holds no secret.
	publicFileMode = 0o644
	// pendingSuffix names the key file written before the log it belongs to.
	pendingSuffix = ".next"
)

// PlatformOptions name the files of the platform log.
type PlatformOptions struct {
	// LogFile is the platform log, the file every shard reads.
	LogFile string
	// KeyFile holds the key that signs the next event of the platform log.
	KeyFile string

	// random is the source of new keys.
	random io.Reader
}

// BindFlags binds the options to the flags of cmd.
func (o *PlatformOptions) BindFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.LogFile, "platform-log-file", o.LogFile,
		"File with the platform log. It is what every shard gets as --identity-platform-log-file.")
	cmd.Flags().StringVar(&o.KeyFile, "platform-key-file", o.KeyFile,
		"File with the key that signs the next event of the platform log. It is replaced with every event: keep it off the shards.")
}

// Validate checks the options.
func (o *PlatformOptions) Validate() error {
	if o.LogFile == "" {
		return errors.New("--platform-log-file is required")
	}
	if o.KeyFile == "" {
		return errors.New("--platform-key-file is required")
	}
	if o.random == nil {
		o.random = rand.Reader
	}
	return nil
}

// readPlatformLog reads a platform log file.
func readPlatformLog(file string) (identity.Log, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return identity.Log{}, err
	}
	return identity.ParsePlatformLog(data)
}

// writeFile replaces the file in one step: a reader never sees half of it.
func writeFile(file string, data []byte, mode os.FileMode) error {
	temporary := file + ".tmp"
	if err := os.WriteFile(temporary, data, mode); err != nil {
		return err
	}
	return os.Rename(temporary, file)
}

func writePlatformLog(file string, log identity.Log) error {
	data, err := identity.MarshalPlatformLog(log)
	if err != nil {
		return err
	}
	return writeFile(file, data, publicFileMode)
}

func readPlatformKey(file string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s does not hold a platform key", file)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func encodePlatformKey(key ed25519.PrivateKey) []byte {
	return []byte(hex.EncodeToString(key.Seed()) + "\n")
}

// init creates the platform log and its key. Existing files are kept.
func (o *PlatformOptions) init() error {
	for _, file := range []string{o.LogFile, o.KeyFile, o.KeyFile + pendingSuffix} {
		if _, err := os.Stat(file); err == nil {
			return fmt.Errorf("%s exists: a platform log is created once", file)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	log, key, err := identity.NewPlatformLog(o.random)
	if err != nil {
		return err
	}
	if err := writeFile(o.KeyFile, encodePlatformKey(key), privateFileMode); err != nil {
		return err
	}
	return writePlatformLog(o.LogFile, log)
}

// seal appends an event with the seals to the platform log and replaces the key.
// It returns the position of the event.
func (o *PlatformOptions) seal(seals ...identity.Seal) (int64, error) {
	log, err := readPlatformLog(o.LogFile)
	if err != nil {
		return 0, err
	}

	// The key of an event is written before the log that needs it. A run that
	// stopped in between left the key the log commits to in the pending file.
	var sealed identity.Log
	var next ed25519.PrivateKey
	var sealErr error
	for _, file := range []string{o.KeyFile, o.KeyFile + pendingSuffix} {
		key, err := readPlatformKey(file)
		if errors.Is(err, os.ErrNotExist) && file != o.KeyFile {
			break
		}
		if err != nil {
			return 0, err
		}
		sealed, next, sealErr = identity.SealPlatform(log, key, o.random, seals...)
		if !errors.Is(sealErr, identity.ErrPlatformKey) {
			break
		}
	}
	if sealErr != nil {
		return 0, sealErr
	}

	if err := writeFile(o.KeyFile+pendingSuffix, encodePlatformKey(next), privateFileMode); err != nil {
		return 0, err
	}
	if err := writePlatformLog(o.LogFile, sealed); err != nil {
		return 0, err
	}
	if err := os.Rename(o.KeyFile+pendingSuffix, o.KeyFile); err != nil {
		return 0, err
	}
	return int64(len(sealed.Events)) - 1, nil
}

// PlatformInitOptions are the options of the command that creates the platform log.
type PlatformInitOptions struct {
	PlatformOptions
	genericclioptions.IOStreams
}

// NewPlatformInitOptions returns the options with their defaults.
func NewPlatformInitOptions(streams genericclioptions.IOStreams) *PlatformInitOptions {
	return &PlatformInitOptions{IOStreams: streams}
}

// Run creates the platform log and its key.
func (o *PlatformInitOptions) Run() error {
	if err := o.init(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(o.Out, "Created platform log %s and platform key %s.\nStart every shard and the virtual workspaces with --identity-platform-log-file=%s.\n",
		o.LogFile, o.KeyFile, o.LogFile)
	return err
}
