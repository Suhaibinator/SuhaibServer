package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateOrigins(t *testing.T) {
	pool := []OriginConfig{{OriginServer: "127.0.0.1", OriginPort: "8080"}}
	route := RouteConfig{PathPrefix: "/api", Origins: pool}
	valid := BackendConfig{Origins: pool, TerminateTLS: true, Routes: []RouteConfig{route}}
	require.NoError(t, valid.ValidateOrigins())
	for name, cfg := range map[string]BackendConfig{
		"empty pool":           {Origins: []OriginConfig{}},
		"invalid port":         {Origins: []OriginConfig{{OriginServer: "app", OriginPort: "65536"}}},
		"mixed fallback":       {Origins: pool, OriginPort: "80"},
		"route on tunnel":      {Origins: pool, Routes: []RouteConfig{route}},
		"empty route":          {Origins: pool, TerminateTLS: true, Routes: []RouteConfig{{PathPrefix: "/api"}}},
		"duplicate":            {Origins: pool, TerminateTLS: true, Routes: []RouteConfig{route, route}},
		"bad prefix":           {Origins: pool, TerminateTLS: true, Routes: []RouteConfig{{PathPrefix: "api", Origins: pool}}},
		"HTTP check on tunnel": {Origins: []OriginConfig{{OriginServer: "app", OriginPort: "80", HealthCheckPath: "/ready"}}},
	} {
		t.Run(name, func(t *testing.T) { require.Error(t, cfg.ValidateOrigins()) })
	}
}
