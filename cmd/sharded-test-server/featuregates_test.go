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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShardFeatureGates_Set(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		values  []string
		want    shardFeatureGates
		wantErr bool
	}{
		"one shard":               {[]string{"1=A=false"}, shardFeatureGates{1: {"A=false"}}, false},
		"several gates":           {[]string{"1=A=false,B=true"}, shardFeatureGates{1: {"A=false,B=true"}}, false},
		"two shards":              {[]string{"0=A=true", "2=A=false"}, shardFeatureGates{0: {"A=true"}, 2: {"A=false"}}, false},
		"one shard given twice":   {[]string{"1=A=false", "1=B=true"}, shardFeatureGates{1: {"A=false", "B=true"}}, false},
		"no index":                {[]string{"A=false"}, shardFeatureGates{}, true},
		"negative index":          {[]string{"-1=A=false"}, shardFeatureGates{}, true},
		"no gates":                {[]string{"1="}, shardFeatureGates{}, true},
		"nothing after the index": {[]string{"1"}, shardFeatureGates{}, true},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			gates := shardFeatureGates{}
			var err error
			for _, value := range cas.values {
				if err = gates.Set(value); err != nil {
					break
				}
			}
			if cas.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cas.want, gates)
		})
	}
}

func TestShardFeatureGates_flagsFor(t *testing.T) {
	t.Parallel()

	gates := shardFeatureGates{1: {"A=false", "B=true"}}

	assert.Equal(t, []string{"--feature-gates=A=false", "--feature-gates=B=true"}, gates.flagsFor(1))
	assert.Empty(t, gates.flagsFor(0), "a shard without gates of its own gets none")
}

func TestFeatureGateFlags(t *testing.T) {
	t.Parallel()

	flags := []string{"--run-virtual-workspaces=false", "--feature-gates=A=true", "--v=2", "--feature-gates=B=false"}

	assert.Equal(t, []string{"--feature-gates=A=true", "--feature-gates=B=false"}, featureGateFlags(flags))
	assert.Empty(t, featureGateFlags([]string{"--v=2"}))
}
