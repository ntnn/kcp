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

// featureGatesFlag is the flag feature gates are handed to a shard and to its virtual workspace server with.
const featureGatesFlag = "--feature-gates="

// shardFeatureGates holds the feature gates given for single shards, by shard index.
// It is the value of the --feature-gates-for-shard flag: index=gates, for example 1=SomeGate=false.
type shardFeatureGates map[int][]string

func (gates shardFeatureGates) String() string {
	return fmt.Sprint(map[int][]string(gates))
}

func (gates shardFeatureGates) Set(value string) error {
	index, featureGates, found := strings.Cut(value, "=")
	if !found || featureGates == "" {
		return fmt.Errorf("expected index=gates, got %q", value)
	}
	shard, err := strconv.Atoi(index)
	if err != nil || shard < 0 {
		return fmt.Errorf("expected a shard index before the first =, got %q", index)
	}
	gates[shard] = append(gates[shard], featureGates)
	return nil
}

// flagsFor returns the feature gate flags for the shard at the index.
// They come after the flags every shard gets, so they win.
func (gates shardFeatureGates) flagsFor(index int) []string {
	flags := make([]string, 0, len(gates[index]))
	for _, featureGates := range gates[index] {
		flags = append(flags, featureGatesFlag+featureGates)
	}
	return flags
}

// featureGateFlags returns the feature gate flags among the flags of a shard.
// The virtual workspace server of the shard has to run with the same gates.
func featureGateFlags(shardFlags []string) []string {
	var flags []string
	for _, flag := range shardFlags {
		if strings.HasPrefix(flag, featureGatesFlag) {
			flags = append(flags, flag)
		}
	}
	return flags
}
