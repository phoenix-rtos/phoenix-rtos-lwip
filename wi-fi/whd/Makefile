#
# Makefile for phoenix-rtos-lwip
#
# Copyright 2019-2021 Phoenix Systems
#
# %LICENSE%
#

NAME := wifi-whd

LOCAL_SRCS := whd_ap.c whd_buffer_api.c whd_cdc_bdc.c whd_chip.c whd_chip_constants.c whd_clm.c \
              whd_commonring.c whd_debug.c whd_events.c whd_flowring.c whd_logging.c whd_management.c \
              whd_msgbuf_txrx.c whd_network_if.c whd_proto.c whd_resource_if.c whd_resources.c \
              whd_ring.c whd_sdpcm.c whd_thread.c whd_utils.c whd_wifi_api.c whd_wifi.c whd_wifi_p2p.c \
              bus_protocols/whd_bus.c bus_protocols/whd_bus_common.c bus_protocols/whd_bus_m2m_protocol.c \
              bus_protocols/whd_bus_sdio_protocol.c bus_protocols/whd_bus_spi_protocol.c \
              bus_protocols/whd_bus_usb_protocol.c

LOCAL_CFLAGS += -DCYHAL_API_VERSION=1

# all code is vendored, licensed as described in LOCAL_SBOM
LICENSE := NONE
# no CPE covers WHD, track Infineon PSIRT advisories by hand
LOCAL_SBOM := sbom.json
include $(static-lib.mk)
