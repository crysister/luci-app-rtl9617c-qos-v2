include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=luci-app-rtl9617c-qos-v2
PKG_VERSION:=2.0.0
PKG_RELEASE:=36
PKG_LICENSE:=GPL-2.0-or-later
PKG_BUILD_DEPENDS:=luci-base/host
PKG_CONFIG_DEPENDS:=CONFIG_PACKAGE_luci-app-rtl9617c-qos-v2_WITH_DPI CONFIG_PACKAGE_kmod-rtl9617c-dpi CONFIG_PACKAGE_luci-app-rtl9617c-qos-v2_WITH_CONNLIMIT CONFIG_PACKAGE_kmod-rtl9617c-connlimit

include $(INCLUDE_DIR)/package.mk

define KernelPackage/rtl9617c-dpi
  SUBMENU:=Network Support
  TITLE:=Realtek Taurus (RTL9617C/9615C/9607DM) first-packet L7 DPI & flow telemetry engine
  DEPENDS:=@(TARGET_taurus||TARGET_rtl9617c) +kmod-nf-conntrack +kmod-nf-flow
  FILES:=$(PKG_BUILD_DIR)/kmod/rtl9617c-dpi.ko
  AUTOLOAD:=$(call AutoLoad,65,rtl9617c-dpi)
endef

define KernelPackage/rtl9617c-dpi/description
  Out-of-tree first-packet L7 DPI and dynamic protection engine for RTL9617C
  hardware flow offloading. Extracts TLS SNI, HTTP Host/URI, native OpenAppFilter
  byte-offset signatures, and BitTorrent/DHT/uTP traffic during the initial packet
  window, detects elephant flows and game PPS bursts, and synchronizes classification
  into upper conntrack mark bits while preserving steady-state hardware offload.
endef

define KernelPackage/rtl9617c-connlimit
  SUBMENU:=Network Support
  TITLE:=Realtek Taurus (RTL9617C/9615C/9607DM) O(1) bidirectional per-MAC connection limiter
  DEPENDS:=@(TARGET_taurus||TARGET_rtl9617c) +kmod-nf-conntrack
  FILES:=$(PKG_BUILD_DIR)/kmod/rtl9617c-connlimit.ko
  AUTOLOAD:=$(call AutoLoad,66,rtl9617c-connlimit)
endef

define KernelPackage/rtl9617c-connlimit/description
  Strict O(1) bidirectional atomic per-MAC concurrent connection limiter using
  conntrack chain events (IPCT_NEW / IPCT_DESTROY). Tracks both LAN->WAN and
  WAN->LAN (DNAT/UPnP/IPv6) TCP/UDP flows and drops excess new connections
  before DPI and hardware offload to protect the 65,536-entry ASIC flow table.
endef

define Package/luci-app-rtl9617c-qos-v2
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Realtek Taurus (RTL9617C/9615C/9607DM) Smart Hardware SQM v2 & Live Cockpit UI
  PKGARCH:=all
  CONFLICTS:=luci-app-rtl9617c-qos
  DEPENDS:=@(TARGET_taurus||TARGET_rtl9617c) +PACKAGE_luci-app-rtl9617c-qos-v2_WITH_DPI:kmod-rtl9617c-dpi +PACKAGE_luci-app-rtl9617c-qos-v2_WITH_CONNLIMIT:kmod-rtl9617c-connlimit +luci-base +tc +kmod-sched-core +kmod-sched-flower +kmod-sched-act-police +rpcd-mod-ucode +ucode-mod-fs +ucode-mod-uci +PACKAGE_luci-app-rtl9617c-qos-v2_WITH_DPI:ucode-mod-socket
  URL:=https://github.com/crysister/luci-app-rtl9617c-qos-v2
endef

define Package/luci-app-rtl9617c-qos-v2/config
  config PACKAGE_luci-app-rtl9617c-qos-v2_WITH_DPI
    bool "Include kernel first-packet L7 DPI engine (kmod-rtl9617c-dpi)"
    depends on PACKAGE_luci-app-rtl9617c-qos-v2
    default y
    help
      Pulls in kmod-rtl9617c-dpi for TLS/QUIC SNI, OpenAppFilter, BitTorrent,
      elephant-flow detection, and behavior audit logging. Disable this option
      to run Smart Hardware SQM v2 in pure hardware QoS mode (L3FE/L3TE/ETS/
      Host Policing/Port Shaper/WRED/DoS) with zero extra kernel module
      overhead, replacing legacy luci-app-rtl9617c-qos (v1).

  config PACKAGE_luci-app-rtl9617c-qos-v2_WITH_CONNLIMIT
    bool "Include O(1) bidirectional per-MAC connection limiter (kmod-rtl9617c-connlimit)"
    depends on PACKAGE_luci-app-rtl9617c-qos-v2
    default y
    help
      Pulls in kmod-rtl9617c-connlimit for O(1) atomic per-MAC TCP/UDP
      concurrent connection limiting (LAN->WAN and WAN->LAN) to protect the
      65,536-entry hardware flow table from high-connection PCDN/P2P clients.
endef

define Package/luci-app-rtl9617c-qos-v2/description
  Next-generation RTL9617C hardware SQM cockpit featuring kernel first-packet L7 DPI
  (TLS SNI, OpenAppFilter custom rules, anti-BT), O(1) per-MAC connection limits,
  8-queue hardware telemetry & hot weight presets, real-time conntrack inspection
  with inline queue/rate controls, RTT autorate shaping, WRED/ECN anti-bufferbloat,
  Host Policing, and full SoC offload UI.
endef

define Package/luci-app-rtl9617c-qos-v2/conffiles
/etc/config/rtl9617c_qos_v2
/etc/config/rtl9617c_connlimit
/etc/config/rtl9617c_audit_syslog
/etc/config/rtl9617c_audit_nas
/etc/rtl9617c-qos-v2/custom_oaf.cfg
/etc/rtl9617c-qos-v2/app_signatures.json
endef

define Package/luci-i18n-rtl9617c-qos-v2-zh-cn
  SECTION:=luci
  CATEGORY:=LuCI
  TITLE:=luci-app-rtl9617c-qos-v2 - zh-cn translation
  HIDDEN:=1
  DEFAULT:=LUCI_LANG_zh_Hans||(ALL&&m)
  DEPENDS:=luci-app-rtl9617c-qos-v2
  PKGARCH:=all
endef

define Package/luci-i18n-rtl9617c-qos-v2-zh-cn/description
  Translation for luci-app-rtl9617c-qos-v2 - 简体中文 (Simplified Chinese)
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/kmod $(PKG_BUILD_DIR)/htdocs $(PKG_BUILD_DIR)/root
	$(CP) ./kmod/. $(PKG_BUILD_DIR)/kmod/
	$(CP) ./htdocs/. $(PKG_BUILD_DIR)/htdocs/
	$(CP) ./root/. $(PKG_BUILD_DIR)/root/
endef

ifneq ($(CONFIG_PACKAGE_kmod-rtl9617c-dpi)$(CONFIG_PACKAGE_kmod-rtl9617c-connlimit),)
define Build/Compile
	+$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)/kmod" \
		BUILD_DPI=$(if $(CONFIG_PACKAGE_kmod-rtl9617c-dpi),1,) \
		BUILD_CONNLIMIT=$(if $(CONFIG_PACKAGE_kmod-rtl9617c-connlimit),1,) \
		modules
endef
else
define Build/Compile
endef
endif

define Package/luci-app-rtl9617c-qos-v2/install
	$(INSTALL_DIR) $(1)/www
	cp -pR $(PKG_BUILD_DIR)/htdocs/* $(1)/www/
	$(INSTALL_DIR) $(1)/
	cp -pR $(PKG_BUILD_DIR)/root/* $(1)/
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/bin/rtl9617c-qos-probe $(1)/usr/bin/rtl9617c-qos-probe
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-qos-v2-apply $(1)/usr/libexec/rtl9617c-qos-v2-apply
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-qos-v2-scheduler $(1)/usr/libexec/rtl9617c-qos-v2-scheduler
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-qos-v2-autorate $(1)/usr/libexec/rtl9617c-qos-v2-autorate
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-qos-v2-fw4-include $(1)/usr/libexec/rtl9617c-qos-v2-fw4-include
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-connlimit-apply $(1)/usr/libexec/rtl9617c-connlimit-apply
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-audit-logger $(1)/usr/libexec/rtl9617c-audit-logger
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-audit-syslog $(1)/usr/libexec/rtl9617c-audit-syslog
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/etc/init.d/rtl9617c-audit-syslog $(1)/etc/init.d/rtl9617c-audit-syslog
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/usr/libexec/rtl9617c-audit-nas $(1)/usr/libexec/rtl9617c-audit-nas
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/root/etc/init.d/rtl9617c-audit-nas $(1)/etc/init.d/rtl9617c-audit-nas
	chmod 0600 $(1)/etc/config/rtl9617c_audit_nas
	chmod 0755 $(1)/usr/share/rpcd/ucode/luci.rtl9617c-qos-v2 \
		   $(1)/etc/init.d/rtl9617c-qos-v2 \
		   $(1)/etc/init.d/rtl9617c-qos-v2-sched \
		   $(1)/etc/init.d/rtl9617c-connlimit \
		   $(1)/etc/hotplug.d/iface/90-rtl9617c-qos-v2 \
		   $(1)/etc/hotplug.d/firewall/90-rtl9617c-qos-v2
endef

define Package/luci-i18n-rtl9617c-qos-v2-zh-cn/install
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	echo "uci set luci.languages.zh_cn='简体中文 (Simplified Chinese)'; uci commit luci" \
		> $(1)/etc/uci-defaults/luci-i18n-rtl9617c-qos-v2-zh-cn
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	$(STAGING_DIR_HOSTPKG)/bin/po2lmo ./po/zh_Hans/rtl9617c-qos-v2.po \
		$(1)/usr/lib/lua/luci/i18n/rtl9617c-qos-v2.zh-cn.lmo
endef

define Package/luci-app-rtl9617c-qos-v2/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	for f in /usr/bin/rtl9617c-qos-probe \
		 /usr/share/rpcd/ucode/luci.rtl9617c-qos-v2 \
		 /usr/libexec/rtl9617c-qos-v2-apply \
		 /usr/libexec/rtl9617c-qos-v2-scheduler \
		 /usr/libexec/rtl9617c-qos-v2-autorate \
		 /usr/libexec/rtl9617c-qos-v2-fw4-include \
		 /usr/libexec/rtl9617c-connlimit-apply \
		 /usr/libexec/rtl9617c-audit-logger \
		 /usr/libexec/rtl9617c-audit-syslog \
		 /etc/init.d/rtl9617c-audit-syslog \
		 /usr/libexec/rtl9617c-audit-nas \
		 /etc/init.d/rtl9617c-audit-nas \
		 /etc/init.d/rtl9617c-qos-v2 \
		 /etc/init.d/rtl9617c-qos-v2-sched \
		 /etc/init.d/rtl9617c-connlimit \
		 /etc/hotplug.d/iface/90-rtl9617c-qos-v2 \
		 /etc/hotplug.d/firewall/90-rtl9617c-qos-v2; do
		[ -f "$$f" ] && chmod 0755 "$$f"
	done
	[ -f /etc/config/rtl9617c_audit_nas ] && chmod 0600 /etc/config/rtl9617c_audit_nas
	rm -f /etc/nftables.d/90-rtl9617c-qos.nft
	for f in qos_v2.uc qos_v2_hw.uc qos_v2_probe.uc qos_v2_connlimit.uc audit_event.uc qos_v2_syslog.uc qos_v2_nas.uc; do
		[ -f "/usr/share/ucode/rtl9617c/$$f" ] && chmod 0644 "/usr/share/ucode/rtl9617c/$$f"
	done
	[ -f /usr/share/rtl9617c-qos-v2/app_signatures.json ] && chmod 0644 /usr/share/rtl9617c-qos-v2/app_signatures.json
	[ -f /usr/share/rtl9617c-qos-v2/custom_oaf.cfg ] && chmod 0644 /usr/share/rtl9617c-qos-v2/custom_oaf.cfg
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/rpcd reload 2>/dev/null || true
	/etc/init.d/rtl9617c-qos-v2 enable 2>/dev/null || true
	/etc/init.d/rtl9617c-qos-v2 reload 2>/dev/null || true
	/etc/init.d/rtl9617c-connlimit enable 2>/dev/null || true
	/etc/init.d/rtl9617c-connlimit reload 2>/dev/null || true
fi
exit 0
endef

define Package/luci-app-rtl9617c-qos-v2/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" != 1 ]; then
	/etc/init.d/rtl9617c-connlimit stop 2>/dev/null || true
	/etc/init.d/rtl9617c-qos-v2 stop 2>/dev/null || true
	rm -f /etc/nftables.d/90-rtl9617c-qos-v2.nft
	uci -q delete firewall.rtl9617c_qos_v2 && uci commit firewall 2>/dev/null || true
	/etc/init.d/firewall reload 2>/dev/null || true
fi
exit 0
endef

$(eval $(call KernelPackage,rtl9617c-dpi))
$(eval $(call KernelPackage,rtl9617c-connlimit))
$(eval $(call BuildPackage,luci-app-rtl9617c-qos-v2))
$(eval $(call BuildPackage,luci-i18n-rtl9617c-qos-v2-zh-cn))
