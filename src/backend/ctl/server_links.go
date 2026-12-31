package ctl

import (
	"fmt"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
)

// serverLinks answers the read command server_links from the settings file on disk. It
// needs nothing from the running backend's sockets: credentials were written into the
// settings by credential preparation on the last apply.
func (c *Call) serverLinks() (any, error) {
	parsed, err := uci.ReadFile(c.env.Paths.Settings)
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	config, err := model.Load(parsed)
	if err != nil {
		return nil, err
	}
	servers := config.Servers
	if name := c.argument(0); name != "" {
		servers = nil
		for _, srv := range config.Servers {
			if srv.Name == name {
				servers = append(servers, srv)
				break
			}
		}
		if servers == nil {
			return nil, fmt.Errorf("no VPN server named %s", name)
		}
	}
	copyConfig := *config
	copyConfig.Servers = servers
	var overrides map[string]string
	if address := c.argument(1); address != "" {
		overrides = make(map[string]string)
		for _, srv := range servers {
			overrides[srv.Name] = address
		}
	}
	return model.ServerLinks(&copyConfig, overrides), nil
}
