include $(TOPDIR)/rules.mk

PKG_NAME:=svoboda
PKG_VERSION:=$(patsubst v%,%,$(if $(PROHOD_VERSION),$(PROHOD_VERSION),0.1.0))
PKG_RELEASE:=1

PKG_MAINTAINER:=Svoboda <dev@svoboda.invalid>
# The backend is GPL-2.0-or-later; the binary links sing-box, which is GPL-3.0-or-later.
PKG_LICENSE:=GPL-2.0-or-later GPL-3.0-or-later

PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

# src/backend of this repository: next to this directory in a checkout, or copied into it
# where the package is built alone in an OpenWrt package tree.
BACKEND_DIR:=$(firstword $(wildcard $(CURDIR)/src/backend $(CURDIR)/../src/backend))

GO_PKG:=github.com/prohod/prohod/src/backend
# The Go command package directory stays cmd/podkop for build scripts that cross-compile ./cmd/podkop;
# the binary installed on the router is /usr/bin/svoboda.
GO_PKG_BUILD_PKG:=$(GO_PKG)/cmd/podkop
# Pure Go (CGO_ENABLED=0), rich protocol set in one package: podkop_slim together with
# podkop_full selects the engine's pfull mode without Chromium/cronet (no with_naive_outbound).
# with_trusttunnel, with_mieru and prohod_servers are tags of our prohod-engine fork (compiled
# from a local engine source checkout staged by Build/Prepare below).
GO_PKG_TAGS:=with_quic,with_utls,with_clash_api,with_wireguard,with_gvisor,with_trusttunnel,with_mieru,prohod_servers,podkop_slim,podkop_full,badlinkname,tfogo_checklinkname0
GO_PKG_LDFLAGS:=-checklinkname=0

# On 32-bit little-endian MIPS the binary has assembly of other authors for ChaCha20 (MIT) and
# Poly1305 (BSD-3-Clause), whose licences ask to go with it: files/NOTICE.mipsle.
MIPSLE:=$(filter mipsel,$(ARCH))
ifneq ($(MIPSLE),)
PKG_LICENSE_FILES+=NOTICE.mipsle
endif
LICENSES_DIR:=/usr/share/licenses/svoboda

ENGINE_SRC_DIR:=$(if $(PROHOD_ENGINE_SRC),$(PROHOD_ENGINE_SRC),/builder/prohod-engine-src)
ENGINE_BASE:=$(shell sed -n 's|^require github.com/sagernet/sing-box v||p;s|^[[:space:]]*github.com/sagernet/sing-box v\([^ ]*\)$$|\1|p' $(BACKEND_DIR)/go.mod | head -n 1)
ENGINE_COMMIT:=$(if $(PROHOD_ENGINE_COMMIT),$(PROHOD_ENGINE_COMMIT),local)
# Release of the sing-box engine fork pinned by go.mod (version.go TestEngineReleaseOfGoMod
# checks this against the release comment of the replace line in go.mod).
ENGINE_RELEASE:=r36
GO_PKG_LDFLAGS_X:=$(GO_PKG).Version=$(PKG_VERSION) \
	$(GO_PKG).EngineRelease=$(ENGINE_RELEASE) \
	github.com/sagernet/sing-box/constant.Version=$(ENGINE_BASE)-pdk-$(ENGINE_COMMIT)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/svoboda
	SECTION:=net
	CATEGORY:=Network
	TITLE:=Svoboda domain routing (sing-box inside)
	URL:=https://github.com/lBlickl/svoboda
	DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle +kmod-nft-tproxy +kmod-nf-conntrack-netlink
	# Hard conflicts only with Podkop forks replaced by Svoboda (their settings are imported).
	# Soft conflicts (https-dns-proxy, nextdns, Tachyon) are asked in install.sh and shown in LuCI,
	# not silently deleted by apk. Old /etc/config/podkop is imported once and never deleted.
	CONFLICTS:=podkop podkop-exp podkop-exp-full podkop-engine podkop-engine-full luci-app-podkop luci-app-podkop-exp
endef

define Package/svoboda/description
	Domain routing with Svoboda. One program: the Svoboda backend in Go with sing-box built
	in as a library, serving its own LuCI page and UCI configuration /etc/config/svoboda.
endef

define Package/svoboda/conffiles
/etc/config/svoboda
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(BACKEND_DIR)/. $(PKG_BUILD_DIR)/
	$(if $(MIPSLE),$(CP) ./files/NOTICE.mipsle $(PKG_BUILD_DIR)/)
	@if [ ! -f "$(ENGINE_SRC_DIR)/go.mod" ]; then echo "Prohod engine source not found in $(ENGINE_SRC_DIR): mount prohod-engine or pass PROHOD_ENGINE_SRC" >&2; exit 1; fi
	rm -rf $(BUILD_DIR)/prohod-engine-local
	$(INSTALL_DIR) $(BUILD_DIR)/prohod-engine-local
	$(CP) $(ENGINE_SRC_DIR)/. $(BUILD_DIR)/prohod-engine-local/
	rm -rf $(BUILD_DIR)/prohod-engine-local/.git
	sed -i 's|^replace github.com/sagernet/sing-box => .*|replace github.com/sagernet/sing-box => $(BUILD_DIR)/prohod-engine-local|' $(PKG_BUILD_DIR)/go.mod
endef

define Package/svoboda/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
# Carry over settings of an installed Prohod, then stop and disable the old services
# before the new one starts so two sing-box daemons never fight over ports.
if [ ! -s /etc/config/svoboda ] && [ -s /etc/config/prohod ]; then
	cp -p /etc/config/prohod /etc/config/svoboda
fi
if [ -x /etc/init.d/prohod ]; then
	/etc/init.d/prohod stop >/dev/null 2>&1 || true
	/etc/init.d/prohod disable >/dev/null 2>&1 || true
fi
if [ -x /etc/init.d/prohod-early ]; then
	/etc/init.d/prohod-early stop >/dev/null 2>&1 || true
	/etc/init.d/prohod-early disable >/dev/null 2>&1 || true
fi
# Migrate /etc/config/podkop once on a fresh install (when neither Svoboda nor old Prohod
# settings exist); the old file is left untouched as a backup. migrate also applies
# in-place steps to an existing /etc/config/svoboda.
if [ ! -s /etc/config/svoboda ] && [ ! -f /etc/config/prohod ] && [ -f /etc/config/podkop ] && [ -x /usr/bin/svoboda ]; then
	/usr/bin/svoboda import_podkop 2>&1 | logger -t svoboda
	logger -t svoboda "settings imported from /etc/config/podkop; the original file remains at /etc/config/podkop"
fi
[ -f /etc/config/svoboda ] && chmod 0600 /etc/config/svoboda
/usr/bin/svoboda migrate 2>&1 | logger -t svoboda
/etc/init.d/svoboda-early enable
if /etc/init.d/svoboda running; then /etc/init.d/svoboda restart; else /etc/init.d/svoboda start; fi
nft list table inet fw4 > /dev/null 2>&1 && /etc/init.d/firewall reload > /dev/null 2>&1
sync
exit 0
endef

define Package/svoboda/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
grep -q '^105 prohod$$' /etc/iproute2/rt_tables 2> /dev/null && sed -i '/^105 prohod$$/d' /etc/iproute2/rt_tables
if [ "$${PKG_UPGRADE}" != 1 ] && [ "$$1" != "upgrade" ]; then
	if [ -x /etc/init.d/svoboda ]; then
		/etc/init.d/svoboda stop >/dev/null 2>&1 || true
	fi
	rm -rf /usr/share/prohod/ui /usr/share/prohod/ui.new /usr/share/prohod/ui.old /usr/share/prohod/ui.builtin
	rm -f /var/state/prohod-ntp /var/state/prohod-ntp-synced /etc/prohod-time
	rm -rf /usr/share/prohod/subscriptions
	rm -f /usr/share/nftables.d/chain-pre/input/31-prohod-servers.nft
fi
if [ "$$(uci -q get firewall.svoboda.path)" = /usr/share/prohod/fw4-include.sh ]; then
	uci -q delete firewall.svoboda && uci -q commit firewall
fi
exit 0
endef

define Package/svoboda/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ "$${PKG_UPGRADE}" != 1 ] && [ "$$1" != "upgrade" ]; then
	nft list table inet fw4 > /dev/null 2>&1 && /etc/init.d/firewall reload > /dev/null 2>&1
fi
exit 0
endef

define Package/svoboda/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/podkop $(1)/usr/bin/svoboda

	$(INSTALL_DIR) $(1)/usr/share/prohod
	$(CP) ./files/usr/share/svoboda/yacd $(1)/usr/share/prohod/
	$(INSTALL_DATA) ./files/usr/share/svoboda/fw4-include.sh $(1)/usr/share/prohod/fw4-include.sh
	$(INSTALL_BIN) ./files/usr/share/svoboda/safe-switch.sh $(1)/usr/share/prohod/safe-switch.sh
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/chain-pre/input
	$(INSTALL_DATA) ./files/usr/share/nftables.d/chain-pre/input/30-svoboda.nft $(1)/usr/share/nftables.d/chain-pre/input/30-svoboda.nft
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/svoboda $(1)/etc/config/svoboda
	chmod 0600 $(1)/etc/config/svoboda
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/svoboda $(1)/etc/init.d/svoboda
	$(INSTALL_BIN) ./files/etc/init.d/svoboda-early $(1)/etc/init.d/svoboda-early
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/99-svoboda $(1)/etc/uci-defaults/99-svoboda
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./files/etc/hotplug.d/iface/50-svoboda $(1)/etc/hotplug.d/iface/50-svoboda
	$(INSTALL_DIR) $(1)/etc/hotplug.d/ntp
	$(INSTALL_DATA) ./files/etc/hotplug.d/ntp/60-svoboda $(1)/etc/hotplug.d/ntp/60-svoboda
	$(INSTALL_DIR) $(1)/lib/upgrade
	$(INSTALL_DATA) ./files/lib/upgrade/svoboda.sh $(1)/lib/upgrade/svoboda.sh
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/lib/upgrade/keep.d/svoboda $(1)/lib/upgrade/keep.d/svoboda
	$(if $(MIPSLE),$(INSTALL_DIR) $(1)$(LICENSES_DIR))
	$(if $(MIPSLE),$(INSTALL_DATA) ./files/NOTICE.mipsle $(1)$(LICENSES_DIR)/)
endef

$(eval $(call BuildPackage,svoboda))
