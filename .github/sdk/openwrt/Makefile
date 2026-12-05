include $(TOPDIR)/rules.mk

PKG_NAME:=ebpf-clat
PKG_VERSION:=1
PKG_RELEASE:=1
PKG_LICENSE:=LGPL-2.1-only OR BSD-2-Clause

include $(INCLUDE_DIR)/package.mk

define Package/ebpf-clat
  SECTION:=net
  CATEGORY:=Network
  TITLE:=eBPF-based CLAT
  DEPENDS:=+libbpf
endef

MAKE_FLAGS+= \
	CLANG=clang-20 \
	BPFTOOL=bpftool \
	CLANG_INCLUDES="-I$(TOOLCHAIN_DIR)/include -I$(STAGING_DIR)/usr/include -I$(STAGING_DIR)/include"

define Build/Compile
	$(call Build/Compile/Default,ebpf-clat)
endef

define Package/ebpf-clat/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/ebpf-clat $(1)/usr/sbin/ebpf-clat
endef

$(eval $(call BuildPackage,ebpf-clat))
