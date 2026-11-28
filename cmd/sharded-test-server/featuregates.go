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

package main

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// featureGatesFlag is the flag feature gates are handed to a shard and to its virtual workspace server with.
	featureGatesFlag = "--feature-gates="
	// platformKeysFileFlag is the flag the platform keys of API identities are handed
	// to a shard and to its virtual workspace server with.
	platformKeysFileFlag = "--identity-platform-keys-file="
)

// perShardValues holds the values of a flag given for single shards, by shard index.
// It is the value of a flag of the form index=value, for example 1=SomeGate=false.
type perShardValues map[int][]string

func (values perShardValues) String() string {
	return fmt.Sprint(map[int][]string(values))
}

func (values perShardValues) Set(value string) error {
	index, flagValue, found := strings.Cut(value, "=")
	if !found || flagValue == "" {
		return fmt.Errorf("expected index=value, got %q", value)
	}
	shard, err := strconv.Atoi(index)
	if err != nil || shard < 0 {
		return fmt.Errorf("expected a shard index before the first =, got %q", index)
	}
	values[shard] = append(values[shard], flagValue)
	return nil
}

// flagsFor returns the values of the shard at the index as flags.
// flag is the flag with its leading dashes and trailing equals sign.
// They come after the flags every shard gets, so they win.
func (values perShardValues) flagsFor(flag string, index int) []string {
	flags := make([]string, 0, len(values[index]))
	for _, value := range values[index] {
		flags = append(flags, flag+value)
	}
	return flags
}

// virtualWorkspaceFlags returns the flags of a shard that its virtual workspace server has to run with as well:
// feature gates and the platform keys of API identities.
func virtualWorkspaceFlags(shardFlags []string) []string {
	var flags []string
	for _, flag := range shardFlags {
		if strings.HasPrefix(flag, featureGatesFlag) || strings.HasPrefix(flag, platformKeysFileFlag) {
			flags = append(flags, flag)
		}
	}
	return flags
}
