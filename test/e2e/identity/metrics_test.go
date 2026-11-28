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
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/component-base/metrics/testutil"

	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"
)

// metricSum scrapes every shard and returns the sum of the samples of the metric that have all the labels.
func metricSum(t *testing.T, server kcptestingserver.RunningServer, name string, labels map[string]string) (float64, error) {
	t.Helper()

	var sum float64
	for _, shardName := range server.ShardNames() {
		client, err := kcpkubernetesclientset.NewForConfig(server.ShardSystemMasterBaseConfig(t, shardName))
		require.NoError(t, err)
		body, err := client.RESTClient().Get().AbsPath("/metrics").Do(t.Context()).Raw()
		if err != nil {
			return 0, err
		}
		metrics := testutil.NewMetrics()
		if err := testutil.ParseMetrics(string(body), &metrics); err != nil {
			return 0, err
		}
	samples:
		for _, sample := range metrics[name] {
			for label, value := range labels {
				if string(sample.Metric[testutil.LabelName(label)]) != value {
					continue samples
				}
			}
			sum += float64(sample.Value)
		}
	}
	return sum, nil
}

// eventuallyMetric waits until the sum of the metric over the shards is at least the wanted value.
func eventuallyMetric(t *testing.T, server kcptestingserver.RunningServer, name string, labels map[string]string, atLeast float64) {
	t.Helper()

	kcptestinghelpers.Eventually(t, func() (bool, string) {
		sum, err := metricSum(t, server, name, labels)
		if err != nil {
			return false, err.Error()
		}
		return sum >= atLeast, name
	}, wait.ForeverTestTimeout, 200*time.Millisecond, "metric %s%v should reach %v", name, labels, atLeast)
}
