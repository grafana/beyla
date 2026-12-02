package discover

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/services"

	beylasvc "github.com/grafana/beyla/v3/pkg/services"
)

func TestResolveIdentityCriteria(t *testing.T) {
	name, ns, host := services.NewGlob("pay*"), services.NewGlob("sh?p"), services.NewGlob("worker")
	plain := &services.GlobAttributes{Path: services.NewGlob("/bin/other")}
	ports := services.IntEnum{}
	require.NoError(t, ports.UnmarshalText([]byte("8080")))
	named := &services.GlobAttributes{Name: "renamed", OpenPorts: ports,
		PIDs: []uint32{12, 11, 10, 9}, Metadata: services.MetadataGlobMap{beylasvc.ServiceName: &name, beylasvc.ServiceNamespace: &ns, "container_name": &host},
		SamplerConfig: &services.SamplerConfig{Name: "always_off"}, Routes: &services.CustomRoutesConfig{},
		Exceptions: &services.ExceptionsOverride{},
	}
	ids := map[app.PID]processIdentity{
		9: {name: "payment"}, 10: {name: "payment", namespace: "shop"}, 11: {name: "payment", namespace: "staging"},
		12: {name: "payments", namespace: "shop"}, 13: {name: "payment", namespace: "shop"},
	}
	criteria := []services.Selector{plain, named}
	got := (ruleSet{include: criteria}).resolve(ids).include
	require.Len(t, got, 3)
	assert.Same(t, plain, got[0])
	for i, pid := range []uint32{10, 12} {
		rule := got[i+1].(*services.GlobAttributes)
		assert.Equal(t, []uint32{pid}, rule.PIDs)
		assert.Equal(t, "renamed", rule.Name)
		assert.Equal(t, ports, rule.OpenPorts)
		assert.Same(t, named.Routes, rule.Routes)
		assert.Same(t, named.Exceptions, rule.Exceptions)
		assert.Same(t, named.SamplerConfig, rule.SamplerConfig)
		assert.Equal(t, services.MetadataGlobMap{"container_name": &host}, rule.Metadata)
	}
	assert.Equal(t, []services.Selector{plain}, (ruleSet{include: criteria}).resolve(nil).include)
	assert.Contains(t, named.Metadata, beylasvc.ServiceName)
	assert.Equal(t, []uint32{12, 11, 10, 9}, named.PIDs)

	ns = services.NewGlob("*")
	byNamespace := &services.GlobAttributes{Metadata: services.MetadataGlobMap{beylasvc.ServiceNamespace: &ns}}
	assert.Len(t, (ruleSet{include: []services.Selector{byNamespace}}).resolve(ids).include, 4)
}
