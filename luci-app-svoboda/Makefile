include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-svoboda
LUCI_NAME:=luci-app-svoboda

PKG_VERSION:=$(patsubst v%,%,$(if $(PROHOD_VERSION),$(PROHOD_VERSION),0.1.0))
PKG_RELEASE:=1

LUCI_TITLE:=Svoboda
LUCI_DEPENDS:=+luci-base +rpcd-mod-file +svoboda
LUCI_PKGARCH:=all
LUCI_LANG.ru:=Русский (Russian)
LUCI_LANG.en:=English

PKG_LICENSE:=GPL-2.0-or-later
PKG_MAINTAINER:=Svoboda <dev@svoboda.invalid>

LUCI_LANGUAGES:=en ru

include $(TOPDIR)/feeds/luci/luci.mk

# The i18n catalog domain is svoboda (po/ru/svoboda.po, po/templates/svoboda.pot), giving the
# Russian locale package luci-i18n-svoboda-ru.
define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
/etc/init.d/rpcd reload 2>/dev/null
sync
exit 0
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)$(HTDOCS)
	$(CP) $(PKG_BUILD_DIR)/htdocs/* $(1)$(HTDOCS)/
	$(INSTALL_DIR) $(1)/
	$(CP) $(PKG_BUILD_DIR)/root/* $(1)/
	sed -i -e 's/__COMPILED_VERSION_VARIABLE__/$(PKG_VERSION)/g' $(1)$(HTDOCS)/luci-static/resources/view/svoboda/main.js || true
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
