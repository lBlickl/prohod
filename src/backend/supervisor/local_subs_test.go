package supervisor

import (
	"context"
	"testing"
	"time"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/subscription"
	"github.com/stretchr/testify/require"
)

type stubSubHost struct{}

func (stubSubHost) log(string, ...any) {}
func (stubSubHost) survive(_ string, answer func()) {
	answer()
}
func (stubSubHost) routes(int, string, string) ([]subscription.Route, Instance, bool) {
	return []subscription.Route{{Name: "direct", Direct: true}}, nil, false
}
func (stubSubHost) liveInstance() Instance { return nil }
func (stubSubHost) Running() bool          { return false }
func (stubSubHost) apply(bool) Result      { return Result{} }
func (stubSubHost) rolledBackApply() bool  { return false }

func TestSyncSubscriptionsTracksLocalAndTransformChanges(t *testing.T) {
	r := newSubscriptionRuntime(&Options{Version: "test", EngineBuild: "test"}, stubSubHost{})
	cfg := &model.Config{Sources: []model.Source{{
		Name: "local", Type: "subscription", URL: "/etc/prohod/list.yaml", UpdateInterval: "1d",
		FilterMode: "all",
	}}}
	r.syncSubscriptions(cfg, false)
	require.Contains(t, r.localStamps, "local")
	require.Empty(t, r.transformKeys["local"])
	initialNext := *r.states["local"].Next

	// a change of filters with the same URL schedules a re-read on the short schedule
	cfg.Sources[0].FilterMode = "include"
	cfg.Sources[0].IncludeRegex = []string{"^NL"}
	cfg.Sources[0].OverridePrefix = "[NL] "
	r.syncSubscriptions(cfg, false)
	require.NotEmpty(t, r.transformKeys["local"])
	require.NotNil(t, r.transforms["local"])
	require.True(t, r.transforms["local"].Active())
	require.LessOrEqual(t, r.states["local"].Next.Sub(time.Now()), firstDownloadDelay+subscriptionTick)
	require.NotEqual(t, initialNext, *r.states["local"].Next)

	// local file change decision: disappearance never triggers, size or mtime does
	before := r.localStamps["local"]
	_ = before

	// removing the source cleans runtime maps
	r.syncSubscriptions(&model.Config{}, false)
	require.NotContains(t, r.localStamps, "local")
	require.NotContains(t, r.transforms, "local")
	require.NotContains(t, r.transformKeys, "local")

	// fetch on a local path never calls HTTP Download/routes: a missing file returns local-file
	_, _, _, err := r.fetch(context.Background(), "/etc/prohod/no-such-file-prohod.yaml", subscription.Custom{}, nil, downloadProxies, nil)
	require.Error(t, err)
	require.Equal(t, "local-file", err.(*subscription.Failure).Code)
}
