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

func TestPerShardValues_Set(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		values  []string
		want    perShardValues
		wantErr bool
	}{
		"one shard":               {[]string{"1=A=false"}, perShardValues{1: {"A=false"}}, false},
		"several gates":           {[]string{"1=A=false,B=true"}, perShardValues{1: {"A=false,B=true"}}, false},
		"two shards":              {[]string{"0=A=true", "2=A=false"}, perShardValues{0: {"A=true"}, 2: {"A=false"}}, false},
		"one shard given twice":   {[]string{"1=A=false", "1=B=true"}, perShardValues{1: {"A=false", "B=true"}}, false},
		"no index":                {[]string{"A=false"}, perShardValues{}, true},
		"negative index":          {[]string{"-1=A=false"}, perShardValues{}, true},
		"no gates":                {[]string{"1="}, perShardValues{}, true},
		"nothing after the index": {[]string{"1"}, perShardValues{}, true},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			gates := perShardValues{}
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

func TestPerShardValues_flagsFor(t *testing.T) {
	t.Parallel()

	gates := perShardValues{1: {"A=false", "B=true"}}

	assert.Equal(t, []string{"--feature-gates=A=false", "--feature-gates=B=true"}, gates.flagsFor(featureGatesFlag, 1))
	assert.Empty(t, gates.flagsFor(featureGatesFlag, 0), "a shard without gates of its own gets none")
}

func TestVirtualWorkspaceFlags(t *testing.T) {
	t.Parallel()

	flags := []string{"--run-virtual-workspaces=false", "--feature-gates=A=true", "--v=2", "--identity-platform-keys-file=/keys.pem", "--feature-gates=B=false"}

	assert.Equal(t, []string{"--feature-gates=A=true", "--identity-platform-keys-file=/keys.pem", "--feature-gates=B=false"}, virtualWorkspaceFlags(flags))
	assert.Empty(t, virtualWorkspaceFlags([]string{"--v=2"}))
}
