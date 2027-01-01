package plan

import (
	"strconv"

	"github.com/prohod/prohod/src/backend/model"
)

// buildServerInbounds adds the inbounds of enabled VPN servers ("config server"). Disabled
// servers emit nothing at all, so a settings file without enabled servers builds the exact
// configuration it built before servers existed.
func (b *builder) buildServerInbounds() {
	if b.vpnServerTags == nil {
		b.vpnServerTags = make(map[string]string)
	}
	for index := range b.config.Servers {
		srv := &b.config.Servers[index]
		if !srv.Enabled {
			continue
		}
		tag := b.claim(model.ServerInboundTag(srv.Name), "prohod-server\x00"+srv.Name)
		b.vpnServerTags[srv.Name] = tag
		inbound := newObject(
			"type", srv.Protocol,
			"tag", tag,
			"listen", srv.Listen,
			"listen_port", int(srv.PortNumber()),
		)
		switch srv.Protocol {
		case "vless":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if !cl.Enabled {
					continue
				}
				user := newObject("name", cl.Username, "uuid", cl.UUID)
				if flow := srv.ClientFlow(cl); flow != "" {
					user.set("flow", flow)
				}
				users = append(users, user)
			}
			inbound.set("users", users)
			if srv.VLESSEncryption != "none" && srv.VLESSDecryption != "" {
				inbound.set("decryption", srv.VLESSDecryption)
			}
		case "trojan", "hysteria2", "anytls":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("name", cl.Username, "password", cl.Password))
				}
			}
			inbound.set("users", users)
		case "shadowsocks":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("name", cl.Username, "password", cl.Password))
				}
			}
			inbound.append("method", srv.Method, "network", []any{"tcp", "udp"}, "users", users)
		case "tuic":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("name", cl.Username, "uuid", cl.UUID, "password", cl.Password))
				}
			}
			inbound.append("users", users, "congestion_control", "cubic")
		case "vmess":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("name", cl.Username, "uuid", cl.UUID))
				}
			}
			inbound.set("users", users)
		case "mixed", "http", "socks":
			if !srv.AllowAnonymous {
				users := make([]any, 0, len(srv.Clients))
				for i := range srv.Clients {
					cl := &srv.Clients[i]
					if cl.Enabled {
						users = append(users, newObject("username", cl.Username, "password", cl.Password))
					}
				}
				inbound.set("users", users)
			}
		case "trusttunnel":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("username", cl.Username, "password", cl.Password))
				}
			}
			inbound.set("users", users)
			switch srv.Network {
			case model.ServerNetworkUDP:
				inbound.set("network", model.ServerNetworkUDP)
			case model.ServerNetworkBoth:
				inbound.set("network", []any{model.ServerNetworkTCP, model.ServerNetworkUDP})
			default:
				inbound.set("network", model.ServerNetworkTCP)
			}
		case "mieru":
			users := make([]any, 0, len(srv.Clients))
			for i := range srv.Clients {
				cl := &srv.Clients[i]
				if cl.Enabled {
					users = append(users, newObject("name", cl.Username, "password", cl.Password))
				}
			}
			inbound.append("users", users, "transport", srv.Transport)
			if mtu, err := strconv.ParseUint(srv.MTU, 10, 32); err == nil && mtu > 0 {
				inbound.set("mtu", uint32(mtu))
			}
			if srv.TrafficPattern != "" {
				inbound.set("traffic_pattern", srv.TrafficPattern)
			}
		}
		if tls := serverInboundTLS(srv); tls != nil {
			inbound.set("tls", tls)
		}
		b.inbounds = append(b.inbounds, inbound)
	}
	for _, orphan := range b.config.OrphanServerClients {
		b.logOnly("VPN server client ", orphan.SectionName, " names server ", orphan.Server, " which is not in the settings: ignored (the row is kept)")
	}
}

func serverInboundTLS(srv *model.Server) *object {
	if !srv.UsesTLS() {
		return nil
	}
	if srv.Security == model.ServerSecurityReality {
		handshakePort, _ := strconv.Atoi(srv.RealityHandshakePort)
		if handshakePort == 0 {
			handshakePort = 443
		}
		tls := newObject("enabled", true, "server_name", srv.RealityHandshakeServer)
		reality := newObject(
			"enabled", true,
			"handshake", newObject("server", srv.RealityHandshakeServer, "server_port", handshakePort),
			"private_key", srv.RealityPrivateKey,
		)
		if srv.RealityShortID != "" {
			reality.set("short_id", []any{srv.RealityShortID})
		}
		tls.set("reality", reality)
		return tls
	}
	tls := newObject(
		"enabled", true,
		"server_name", srv.ServerName(),
		"certificate_path", srv.CertificatePath(),
		"key_path", srv.KeyPath(),
	)
	if srv.Protocol == "tuic" {
		tls.set("alpn", []any{"h3"})
	}
	return tls
}

func (b *builder) serverInboundTags() []string {
	var tags []string
	for index := range b.config.Servers {
		srv := &b.config.Servers[index]
		if !srv.Enabled {
			continue
		}
		tag := b.vpnServerTags[srv.Name]
		if tag == "" {
			tag = model.ServerInboundTag(srv.Name)
		}
		tags = append(tags, tag)
	}
	return tags
}

// buildServerRouteRules makes the rules of enabled VPN server inbounds: per-client
// routing overrides first, then domain/list rules or the server's mode, and a catch-all
// to the fallback so server traffic never falls through to unrelated client rules.
func (b *builder) buildServerRouteRules() []*rule {
	var result []*rule
	for index := range b.config.Servers {
		srv := &b.config.Servers[index]
		if !srv.Enabled {
			continue
		}
		tag := b.vpnServerTags[srv.Name]
		if tag == "" {
			tag = model.ServerInboundTag(srv.Name)
		}
		for i := range srv.Clients {
			cl := &srv.Clients[i]
			if !cl.Enabled || cl.RoutingMode == "" {
				continue
			}
			var target string
			switch cl.RoutingMode {
			case model.ServerRoutingDirect:
				target = tagDirectOutbound
			case model.ServerRoutingSection:
				if cl.RoutingSection != "" {
					target = b.ruleOutbound(cl.RoutingSection)
				}
			}
			if target != "" {
				result = append(result, &rule{fields: newObject(
					"action", "route", "inbound", tag, "auth_user", cl.Username, "outbound", target,
				)})
			}
		}

		switch srv.RoutingMode {
		case model.ServerRoutingDirect:
			result = append(result, &rule{fields: newObject(
				"action", "route", "inbound", tag, "outbound", tagDirectOutbound,
			)})
		case model.ServerRoutingSection:
			if sec := b.config.Section(srv.RoutingSection); sec != nil {
				fields := b.sectionRoute(sec, tag)
				result = append(result, &rule{fields: fields})
			}
		default: // rules
			for s := range b.config.Sections {
				sec := &b.config.Sections[s]
				if !b.routes(sec) {
					continue
				}
				routeFields := b.sectionRoute(sec, tag)
				for _, target := range b.sectionListTargets(sec.Name) {
					if target == nil || target.fields == nil || !hasRuleSet(target.fields) && !hasAnyField(target.fields, "port", "port_range") {
						continue
					}
					fields := cloneObject(target.fields)
					fields.remove("source_ip_cidr")
					fields.remove("inbound")
					fields.set("inbound", tag)
					// keep route action fields of the rule (outbound or reject); make sure
					// outbound is the selector the section uses now
					if outbound, ok := routeFields.get("outbound"); ok {
						fields.set("outbound", outbound)
					}
					result = append(result, &rule{fields: fields})
				}
			}
			fallback := newObject("action", "route", "inbound", tag, "outbound", tagDirectOutbound)
			if srv.RoutingSection != "" {
				if sec := b.config.Section(srv.RoutingSection); sec != nil {
					fallback = b.sectionRoute(sec, tag)
				}
			}
			result = append(result, &rule{fields: fallback})
		}
	}
	return result
}

func (b *builder) sectionListTargets(sectionName string) []*rule {
	name := "section " + sectionName
	var result []*rule
	for _, entry := range b.routeRules {
		if entry.name == name && entry.fields != nil {
			result = append(result, entry)
		}
	}
	return result
}

func hasAnyField(fields *object, names ...string) bool {
	for _, name := range names {
		if _, ok := fields.get(name); ok {
			return true
		}
	}
	return false
}

func hasRuleSet(fields *object) bool {
	value, ok := fields.get("rule_set")
	if !ok {
		return false
	}
	switch list := value.(type) {
	case []any:
		return len(list) > 0
	default:
		return value != nil && value != ""
	}
}
