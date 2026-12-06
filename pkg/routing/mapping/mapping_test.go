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

package mapping

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		content  string
		expected []Mapping
		wantErr  string
	}{
		"mappings": {
			content: `
- path: /clusters/
  backend: https://shard:6443
  backend_server_ca: ca.crt
  proxy_client_cert: client.crt
  proxy_client_key: client.key
- path: /services/example/clusters/{cluster}
  backend: https://example:6444
  user_header: X-User
  group_header: X-Group
  extra_header_prefix: X-Extra-
- path: /
  backend: https://default:6443
`,
			expected: []Mapping{
				{Path: "/clusters/", Backend: "https://shard:6443", BackendServerCA: "ca.crt", ProxyClientCert: "client.crt", ProxyClientKey: "client.key"},
				{Path: "/services/example/clusters/{cluster}", Backend: "https://example:6444", UserHeader: "X-User", GroupHeader: "X-Group", ExtraHeaderPrefix: "X-Extra-"},
				{Path: "/", Backend: "https://default:6443"},
			},
		},
		"empty file":               {content: "", expected: nil},
		"not yaml":                 {content: "{", wantErr: "parsing mapping file"},
		"relative path":            {content: "- path: services/x\n  backend: https://x", wantErr: "the path must start with /"},
		"below the shards mapping": {content: "- path: /clusters/root\n  backend: https://x", wantErr: "paths below /clusters/ are reserved"},
		"cluster declared twice":   {content: "- path: /a/{cluster}/b/{cluster}\n  backend: https://x", wantErr: "more than once"},
		"other wildcard":           {content: "- path: /a/{name}/clusters/{cluster}\n  backend: https://x", expected: []Mapping{{Path: "/a/{name}/clusters/{cluster}", Backend: "https://x"}}},
		"trailing wildcard":        {content: "- path: /a/{rest...}\n  backend: https://x", wantErr: "is not a wildcard for one path element"},
		"reserved wildcard":        {content: "- path: /a/{trail}\n  backend: https://x", wantErr: "is not a wildcard for one path element"},
		"end of path wildcard":     {content: "- path: /a/{$}\n  backend: https://x", wantErr: "is not a wildcard for one path element"},
		"wildcard in an element":   {content: "- path: /a/b{name}\n  backend: https://x", wantErr: "is not a wildcard for one path element"},
		"unbalanced brace":         {content: "- path: /a/{cluster\n  backend: https://x", wantErr: "is not a wildcard for one path element"},
		"bad backend":              {content: "- path: /a\n  backend: \"https://x:port\"", wantErr: "parsing backend URL"},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			filename := filepath.Join(t.TempDir(), "mapping.yaml")
			require.NoError(t, os.WriteFile(filename, []byte(cas.content), 0o600))

			mappings, err := Load(filename)
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				assert.Nil(t, mappings)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cas.expected, mappings)
		})
	}
}

func TestLoad_missingFile(t *testing.T) {
	t.Parallel()

	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	require.ErrorContains(t, err, "reading mapping file")
}

func TestMapping_HasCluster(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		path     string
		shards   bool
		expected bool
	}{
		"shards":                  {"/clusters/", true, true},
		"shards, no slash":        {"/clusters", true, true},
		"declared":                {"/services/x/clusters/{cluster}", false, true},
		"declared, trailing":      {"/e2e/clusters/{cluster}/", false, true},
		"clusters without a name": {"/services/x/clusters", false, false},
		"plain":                   {"/services/x", false, false},
		"root":                    {"/", false, false},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			mapping := Mapping{Path: cas.path}
			assert.Equal(t, cas.shards, mapping.IsShards())
			assert.Equal(t, cas.expected, mapping.HasCluster())
		})
	}
}

func TestMapping_Transport(t *testing.T) {
	t.Parallel()

	_, err := Mapping{}.Transport()
	require.ErrorContains(t, err, "reading CA file", "a mapping without a CA must not get a transport")

	ca := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(ca, []byte("not a certificate"), 0o600))
	_, err = Mapping{BackendServerCA: ca}.Transport()
	require.ErrorContains(t, err, "holds no certificate")
}
