package plugin

import (
	"context"
	"fmt"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// ContextFunc builds the PluginConfig sent with one invocation and returns the
// registry whose tools persist the result. Both come from one snapshot of the
// active engagement, so the plugin is never told one engagement while its
// results are written to another.
type ContextFunc func(ctx context.Context) (PluginConfig, *tools.Registry, error)

// EngagementContext returns a ContextFunc that asks active for the current
// engagement and its registry on every call and loads the engagement's name
// and scope from store. It fails for an engagement that no longer exists, so
// the plugin is not run.
func EngagementContext(store tools.Store, active func() (taskID, explorationID int64, registry *tools.Registry), dataDir string, proxy *Proxy) ContextFunc {
	return func(ctx context.Context) (PluginConfig, *tools.Registry, error) {
		taskID, explorationID, registry := active()
		cfg := PluginConfig{
			Engagement: Engagement{ID: taskID, ExplorationID: explorationID},
			InScope:    []tools.ScopeRule{},
			DataDir:    dataDir,
			Proxy:      proxy,
		}
		if taskID <= 0 {
			return cfg, registry, nil
		}
		// The rules are read before the existence check so that a deletion
		// between the two reads refuses the call instead of sending an empty
		// scope, which plugins read as everything allowed.
		rules, err := store.ListScopeRules(ctx, taskID)
		if err != nil {
			return PluginConfig{}, nil, fmt.Errorf("loading scope for engagement %d: %w", taskID, err)
		}
		eng, err := store.GetEngagement(ctx, taskID)
		if err != nil {
			return PluginConfig{}, nil, fmt.Errorf("loading engagement %d: %w", taskID, err)
		}
		if eng == nil {
			return PluginConfig{}, nil, fmt.Errorf("engagement %d does not exist", taskID)
		}
		cfg.Engagement.Name = eng.Goal
		if len(rules) > 0 {
			cfg.InScope = rules
		}
		return cfg, registry, nil
	}
}
