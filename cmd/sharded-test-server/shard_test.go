/*
Copyright 2022 The kcp Authors.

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

import "testing"

func TestEmbeddedEtcdClientPort(t *testing.T) {
	t.Parallel()
	scenarios := []struct {
		n            int
		expectedPort int
	}{
		{
			1,
			2381,
		},
		{
			2,
			2383,
		},
		{
			3,
			2385,
		},
		{
			4,
			2387,
		},
		{
			5,
			2389,
		},
		{
			6,
			2391,
		},
	}

	for _, scenario := range scenarios {
		actualPort := embeddedEtcdClientPort(scenario.n)
		if actualPort != scenario.expectedPort {
			t.Fatalf("unexpected etcd client port %d, expected %d, for n = %d", actualPort, scenario.expectedPort, scenario.n)
		}
	}
}

func TestEmbeddedEtcdPeerPort(t *testing.T) {
	t.Parallel()
	scenarios := []struct {
		n            int
		expectedPort int
	}{
		{
			1,
			2382,
		},
		{
			2,
			2384,
		},
		{
			3,
			2386,
		},
		{
			4,
			2388,
		},
		{
			5,
			2390,
		},
		{
			6,
			2392,
		},
	}

	for _, scenario := range scenarios {
		actualPort := embeddedEtcdPeerPort(scenario.n)
		if actualPort != scenario.expectedPort {
			t.Fatalf("unexpected etcd peer port %d, expected %d, for n = %d", actualPort, scenario.expectedPort, scenario.n)
		}
	}
}

func TestPerShardFlag(t *testing.T) {
	t.Parallel()
	scenarios := map[string]struct {
		index int
		flag  string
		ok    bool
	}{
		"--shard1-feature-gates=A=false": {1, "--feature-gates=A=false", true},
		"--shard12-v=4":                  {12, "--v=4", true},
		"--shard-feature-gates=A=true":   {0, "", false},
		"--shard1":                       {0, "", false},
		"--shards1-v=4":                  {0, "", false},
		"--number-of-shards=2":           {0, "", false},
	}

	for arg, scenario := range scenarios {
		index, flag, ok := perShardFlag(arg)
		if index != scenario.index || flag != scenario.flag || ok != scenario.ok {
			t.Fatalf("unexpected result (%d, %q, %t) for %q, expected (%d, %q, %t)", index, flag, ok, arg, scenario.index, scenario.flag, scenario.ok)
		}
	}
}

func TestVirtualWorkspaceFlags(t *testing.T) {
	t.Parallel()
	flags := []string{"--run-virtual-workspaces=false", "--feature-gates=A=true", "--v=2", "--identity-platform-log-file=/tmp/log.json", "--feature-gates=A=false"}
	got := virtualWorkspaceFlags(flags)
	want := []string{"--feature-gates=A=true", "--identity-platform-log-file=/tmp/log.json", "--feature-gates=A=false"}
	if len(got) != len(want) {
		t.Fatalf("unexpected flags %v, expected %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected flags %v, expected %v", got, want)
		}
	}
	if got := virtualWorkspaceFlags(nil); got != nil {
		t.Fatalf("unexpected flags %v", got)
	}
}
