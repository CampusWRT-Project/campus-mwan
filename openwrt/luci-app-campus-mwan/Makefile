# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for CampusMWAN (Rust + Aya eBPF Multi-WAN)
LUCI_DEPENDS:=+campus-mwan +luci-base +ucode-mod-socket
LUCI_PKGARCH:=all

PKG_VERSION:=0.1.0
PKG_RELEASE:=2

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
