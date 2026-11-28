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

package options

import (
	"fmt"

	"github.com/spf13/pflag"

	"k8s.io/client-go/rest"

	kcpkubernetesinformers "github.com/kcp-dev/client-go/informers"
	kcpinformers "github.com/kcp-dev/sdk/client/informers/externalversions"
	"github.com/kcp-dev/sdk/identity"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/rootapiserver"

	kcpfeatures "github.com/kcp-dev/kcp/pkg/features"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
	adminoptions "github.com/kcp-dev/kcp/pkg/virtual/admin/options"
	apiexportoptions "github.com/kcp-dev/kcp/pkg/virtual/apiexport/options"
	apiresourceschemaoptions "github.com/kcp-dev/kcp/pkg/virtual/apiresourceschema/options"
	initializingworkspacesoptions "github.com/kcp-dev/kcp/pkg/virtual/initializingworkspaces/options"
	migratingworkspacesoptions "github.com/kcp-dev/kcp/pkg/virtual/migratingworkspaces/options"
	replicationoptions "github.com/kcp-dev/kcp/pkg/virtual/replication/options"
	terminatingworkspaceoptions "github.com/kcp-dev/kcp/pkg/virtual/terminatingworkspaces/options"
)

const (
	virtualWorkspacesFlagPrefix = "virtual-workspaces-"

	identityPlatformKeysFileFlag = "identity-platform-keys-file"
)

type Options struct {
	APIExport              *apiexportoptions.APIExport
	APIResourceSchema      *apiresourceschemaoptions.APIResourceSchema
	InitializingWorkspaces *initializingworkspacesoptions.InitializingWorkspaces
	MigratingWorkspaces    *migratingworkspacesoptions.MigratingWorkspaces
	TerminatingWorkspaces  *terminatingworkspaceoptions.TerminatingWorkspaces

	// IdentityPlatformKeysFile is the path of a file with the public keys
	// that may certify and recover API identities.
	IdentityPlatformKeysFile string
}

func NewOptions() *Options {
	return &Options{
		APIExport:              apiexportoptions.New(),
		APIResourceSchema:      apiresourceschemaoptions.New(),
		InitializingWorkspaces: initializingworkspacesoptions.New(),
		MigratingWorkspaces:    migratingworkspacesoptions.New(),
		TerminatingWorkspaces:  terminatingworkspaceoptions.New(),
	}
}

func (o *Options) Validate() []error {
	var errs []error

	errs = append(errs, o.APIExport.Validate(virtualWorkspacesFlagPrefix)...)
	errs = append(errs, o.APIResourceSchema.Validate(virtualWorkspacesFlagPrefix)...)
	errs = append(errs, o.InitializingWorkspaces.Validate(virtualWorkspacesFlagPrefix)...)
	errs = append(errs, o.MigratingWorkspaces.Validate(virtualWorkspacesFlagPrefix)...)
	errs = append(errs, o.TerminatingWorkspaces.Validate(virtualWorkspacesFlagPrefix)...)

	if _, err := identity.LoadPlatformKeys(o.IdentityPlatformKeysFile); err != nil {
		errs = append(errs, fmt.Errorf("--%s: %w", identityPlatformKeysFileFlag, err))
	}

	return errs
}

func (o *Options) AddFlags(fs *pflag.FlagSet) {
	o.InitializingWorkspaces.AddFlags(fs, virtualWorkspacesFlagPrefix)
	o.MigratingWorkspaces.AddFlags(fs, virtualWorkspacesFlagPrefix)
	o.TerminatingWorkspaces.AddFlags(fs, virtualWorkspacesFlagPrefix)
	o.APIExport.AddFlags(fs, virtualWorkspacesFlagPrefix)
	o.APIResourceSchema.AddFlags(fs, virtualWorkspacesFlagPrefix)

	fs.StringVar(&o.IdentityPlatformKeysFile, identityPlatformKeysFileFlag, o.IdentityPlatformKeysFile,
		"Path to a file with the Ed25519 public keys, as PEM blocks of type PUBLIC KEY, that may certify and recover API identities. "+
			"It must have the same keys on every shard and virtual workspace server. Used with the IdentityStatements feature gate only.")
}

// NewVirtualWorkspaces builds the configured virtual workspaces.
//
// externalLogicalClusterAdminConfig is an optional client config that points
// at the front-proxy and is used by VWs that need to reach clusters hosted on
// other shards (e.g. for SubjectAccessReview against the workspacetype's
// cluster). When nil, all VW operations go through config (the local shard
// loopback), which is correct for non-sharded deployments.
func (o *Options) NewVirtualWorkspaces(
	config *rest.Config,
	cacheConfig *rest.Config,
	externalLogicalClusterAdminConfig *rest.Config,
	rootPathPrefix string,
	wildcardKubeInformers kcpkubernetesinformers.SharedInformerFactory,
	wildcardKcpInformers, cachedKcpInformers kcpinformers.SharedInformerFactory,
) ([]rootapiserver.NamedVirtualWorkspace, error) {
	// The virtual workspaces judge identities by what the cache server has, as they do for everything about APIExports.
	platformKeys, err := identity.LoadPlatformKeys(o.IdentityPlatformKeysFile)
	if err != nil {
		return nil, err
	}
	identityResolver := identity.NewResolver(platformKeys)
	holders.RegisterAPIExports(identityResolver, nil, cachedKcpInformers.Apis().V1alpha2().APIExports())
	// Without the cache APIs the informer of ClusterCachedResources never syncs,
	// and no identity could be resolved while a kind of holder is unknown.
	if kcpfeatures.DefaultFeatureGate.Enabled(kcpfeatures.CacheAPIs) {
		holders.RegisterClusterCachedResources(identityResolver, nil, cachedKcpInformers.Cache().V1alpha1().ClusterCachedResources())
	}
	identityServing := identity.NewServing(identityResolver, func() bool {
		return kcpfeatures.DefaultFeatureGate.Enabled(kcpfeatures.IdentityStatements)
	})

	apiexports, err := o.APIExport.NewVirtualWorkspaces(rootPathPrefix, config, cachedKcpInformers, wildcardKcpInformers, identityResolver, identityServing)
	if err != nil {
		return nil, err
	}

	apiresourceschemas, err := o.APIResourceSchema.NewVirtualWorkspaces(rootPathPrefix, config, cachedKcpInformers, wildcardKcpInformers)
	if err != nil {
		return nil, err
	}

	initializingworkspaces, err := o.InitializingWorkspaces.NewVirtualWorkspaces(rootPathPrefix, config, externalLogicalClusterAdminConfig, wildcardKcpInformers, cachedKcpInformers)
	if err != nil {
		return nil, err
	}

	replications, err := replicationoptions.New().NewReplication(
		rootPathPrefix,
		config,
		cacheConfig,
		wildcardKcpInformers,
		cachedKcpInformers,
		identityResolver,
		identityServing,
	)
	if err != nil {
		return nil, err
	}

	adminVW, err := adminoptions.New().NewAdmin(
		rootPathPrefix,
		config,
		cacheConfig,
		cachedKcpInformers,
		platformKeys,
	)
	if err != nil {
		return nil, err
	}

	terminatingworkspaces, err := o.TerminatingWorkspaces.NewVirtualWorkspaces(rootPathPrefix, config, externalLogicalClusterAdminConfig, wildcardKcpInformers, cachedKcpInformers)
	if err != nil {
		return nil, err
	}

	migratingworkspaces, err := o.MigratingWorkspaces.NewVirtualWorkspaces(rootPathPrefix, config)
	if err != nil {
		return nil, err
	}

	all, err := Merge(apiexports, apiresourceschemas, initializingworkspaces, replications, adminVW, terminatingworkspaces, migratingworkspaces)
	if err != nil {
		return nil, err
	}

	return all, nil
}

func Merge(sets ...[]rootapiserver.NamedVirtualWorkspace) ([]rootapiserver.NamedVirtualWorkspace, error) {
	var workspaces []rootapiserver.NamedVirtualWorkspace
	seen := map[string]bool{}
	for _, set := range sets {
		for _, vw := range set {
			if seen[vw.Name] {
				return nil, fmt.Errorf("duplicate virtual workspace %q", vw.Name)
			}
			seen[vw.Name] = true
		}
		workspaces = append(workspaces, set...)
	}
	return workspaces, nil
}
