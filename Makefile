#
# Makefile for phoenix-rtos-lwip
#
# Copyright 2019-2021 Phoenix Systems
#
# %LICENSE%
#

include ../phoenix-rtos-build/Makefile.common

REPO_LICENSE := BSD-3-Clause

# set local path manually as we're including other Makefiles here (as an empty var - TOPDIR)
LOCAL_DIR :=

.DEFAULT_GOAL := all

LWIPOPTS_DIR ?= "include/default-opts"

# default path for the programs to be installed in rootfs
DEFAULT_INSTALL_PATH := /sbin

# core LwIP component
LWIPDIR := lib-lwip/src
include $(LWIPDIR)/Filelists.mk
LWIP_EXCLUDE := netif/slipif.c
LWIP_SRCS := $(filter-out $(addprefix $(LWIPDIR)/,$(LWIP_EXCLUDE)),$(LWIPNOAPPSFILES))

# G3-PLC modifications to core LwIP
ifeq ($(LWIP_G3_BUILD), yes)
CFLAGS := $(CFLAGS) -I./g3/
include g3/Makefile
endif

CFLAGS += -Wundef -Iinclude -Ilib-lwip/src/include -I"$(LWIPOPTS_DIR)"
ifeq ($(LWIP_G3_BUILD), yes)
CFLAGS += -I$(PREFIX_BUILD)/phrtos3-include -I$(PREFIX_PROJECT)/G3-PLC/ps_g3_phy/api/include
endif

NAME := lwip-core
SRCS := $(LWIP_SRCS)
# Disabling warnings from lib-lwip, as their code does not comply with these rules for now.
LOCAL_CFLAGS += -Wno-char-subscripts -Wno-format-zero-length
# don't install include subdir contents, these are actually internal headers
LOCAL_HEADER_DIR := nothing
# IMPORTANT: on lib-lwip bumps, update the purl and the cherry-pick list (pedigree.patches) in sbom.json
LOCAL_SBOM := sbom.json $(if $(filter yes,$(LWIP_G3_BUILD)),g3/sbom.json)
include $(static-lib.mk)

# should define NET_DRIVERS and platform driver sources
-include _targets/Makefile.$(TARGET_FAMILY)-$(TARGET_SUBFAMILY)

ifeq (${LWIP_WIFI_BUILD},yes)
CFLAGS += -Iwi-fi/hal -Iwi-fi/lwip -Iwi-fi/whd
# secure-boot chips (e.g. CYW5557x) need the bootloader handshake, older ones must not use it
ifeq (${LWIP_WIFI_BLHS},yes)
CFLAGS += -DBLHS_SUPPORT
endif
include wi-fi/hal/Makefile
include wi-fi/whd/Makefile
include wi-fi/lwip/Makefile
endif

ifeq (${LWIP_IPSEC_BUILD},yes)
include ipsec/Makefile
endif

include drivers/Makefile
include port/Makefile

DEFAULT_COMPONENTS := $(ALL_COMPONENTS)

# create generic targets
.PHONY: all install clean
all: $(DEFAULT_COMPONENTS)
install: $(patsubst %,%-install,$(DEFAULT_COMPONENTS))
clean: $(patsubst %,%-clean,$(ALL_COMPONENTS))
