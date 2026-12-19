################################################################################
#
# tamagakid
#
################################################################################

# Built from this repository (the parent of the br2-external tree).
TAMAGAKID_VERSION = local
TAMAGAKID_SITE = $(BR2_EXTERNAL_TAMAGAKI_PATH)/..
TAMAGAKID_SITE_METHOD = local
TAMAGAKID_LICENSE = GPL-3.0
TAMAGAKID_LICENSE_FILES = LICENSE

TAMAGAKID_GOMOD = github.com/vril-dev/tamagaki
TAMAGAKID_BUILD_TARGETS = cmd/tamagakid
TAMAGAKID_LDFLAGS = -s -w -X main.version=$(TAMAGAKID_VERSION)
# A static binary that needs nothing from the C library.
TAMAGAKID_GO_ENV = CGO_ENABLED=0

# The local site method skips the download step, where Buildroot would
# normally vendor the Go modules, so vendor them before building.
define TAMAGAKID_VENDOR_MODULES
	cd $(@D) && $(HOST_GO_COMMON_ENV) GOFLAGS=-mod=mod \
		GOPROXY=$(call qstrip,$(BR2_GOPROXY)) $(GO_BIN) mod vendor
endef
TAMAGAKID_PRE_BUILD_HOOKS += TAMAGAKID_VENDOR_MODULES

define TAMAGAKID_INSTALL_CONFIG
	$(INSTALL) -D -m 0644 $(@D)/configs/tamagakid.conf.example \
		$(TARGET_DIR)/usr/share/tamagaki/tamagakid.conf.example
endef
TAMAGAKID_POST_INSTALL_TARGET_HOOKS += TAMAGAKID_INSTALL_CONFIG

define TAMAGAKID_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(TAMAGAKID_PKGDIR)/S50tamagakid \
		$(TARGET_DIR)/etc/init.d/S50tamagakid
endef

$(eval $(golang-package))
