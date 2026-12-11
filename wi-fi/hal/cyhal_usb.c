/*
 * Phoenix-RTOS --- LwIP port
 *
 * LwIP Wi-Fi - USB HAL
 *
 * Copyright 2025 Phoenix Systems
 * Author: Julian Uziembło
 *
 * This file is part of Phoenix-RTOS.
 *
 * %LICENSE%
 */

#include "cybsp.h"
#if (CYBSP_WIFI_INTERFACE_TYPE == CYBSP_USB_INTERFACE)

#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <sys/minmax.h>
#include <unistd.h>

#include <usbprocdriver.h>
#include <usbdriver.h>
#include <usbhost.h>
#include <usb.h>

#include "cy_log.h"
#include "cyabs_rtos.h"
#include "cyhal_usb.h"

#include <board_config.h>

#ifndef CYHAL_USB_DRIVER_THREAD_PRIO
#define CYHAL_USB_DRIVER_THREAD_PRIO 4
#endif

#define CYHAL_USB_DRIVER_THREADS 1
#define CYHAL_USB_MAX_BULK_SIZE  2048


static struct {
	struct {
		cyhal_usb_transfer_completion_cb_t onCompletion;
		cyhal_usb_device_state_cb_t onInsertion;
		cyhal_usb_device_state_cb_t onDeletion;
	} cb;

	handle_t mutex;

	struct {
		int id, dev, bus, interface;
		cyhal_usb_devinfo_t info;
	} dev;

	int pipeCtrl, pipeIntIn, pipeBulkIn, pipeBulkOut;
	int urb;

	atomic_bool rxPending;
} cyusb_common;


static int cyhal_usb_handleInsertion(usb_driver_t *drv, usb_devinfo_t *ins, usb_event_insertion_t *event_out)
{
	int err = 0;

	mutexLock(cyusb_common.mutex);

	if (cyusb_common.dev.id != 0) { /* one device already inserted */
		mutexUnlock(cyusb_common.mutex);
		assert(cyusb_common.dev.id != ins->locationID); /* sanity check: new device can't have the same locationID as the already inserted one */
		cy_log_msg(CYLF_USB, CY_LOG_WARNING, "one device already running (id=%d) and this driver cannot handle multiple devices - dropping new device id=%d.\n", cyusb_common.dev.id, ins->locationID);
		return 0;
	}

	cyusb_common.urb = -1;

	do {
		cyusb_common.pipeCtrl = usb_open(drv, ins, usb_transfer_control, 0);
		if (cyusb_common.pipeCtrl < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to open ctrl pipe\n");
			err = -EIO;
			break;
		}

		err = usb_setConfiguration(drv, cyusb_common.pipeCtrl, 1);
		if (err < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to set configuration\n");
			err = -EIO;
			break;
		}

		cyusb_common.pipeIntIn = usb_open(drv, ins, usb_transfer_interrupt, usb_dir_in);
		if (cyusb_common.pipeIntIn < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to open interrupt IN pipe\n");
			err = -EIO;
			break;
		}

		cyusb_common.pipeBulkIn = usb_open(drv, ins, usb_transfer_bulk, usb_dir_in);
		if (cyusb_common.pipeBulkIn < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to open bulk IN pipe\n");
			err = -EIO;
			break;
		}

		cyusb_common.pipeBulkOut = usb_open(drv, ins, usb_transfer_bulk, usb_dir_out);
		if (cyusb_common.pipeBulkOut < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to open bulk OUT pipe\n");
			err = -EIO;
			break;
		}

		cyusb_common.urb = usb_urbAlloc(drv, cyusb_common.pipeBulkIn, NULL, usb_dir_in, CYHAL_USB_MAX_BULK_SIZE, usb_transfer_bulk);
		if (cyusb_common.urb < 0) {
			cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to allocate URB\n");
			err = -ENOMEM;
			break;
		}

		cyusb_common.dev.id = ins->locationID;
		cyusb_common.dev.dev = ins->dev;
		cyusb_common.dev.bus = ins->bus;
		cyusb_common.dev.interface = ins->interface;
		cyusb_common.dev.info = (cyhal_usb_devinfo_t) {
			.vid = ins->descriptor.idVendor,
			.pid = ins->descriptor.idProduct,
		};
	} while (0);

	mutexUnlock(cyusb_common.mutex);

	if (err < 0) {
		return err;
	}

	/* don't create filesystem devices by ourselves (at least for now) */
	event_out->deviceCreated = false;

	if (cyusb_common.cb.onInsertion != NULL) {
		cyusb_common.cb.onInsertion(&cyusb_common.dev.info);
	}

	return 0;
}


static int cyhal_usb_handleDeletion(usb_driver_t *drv, usb_deletion_t *del)
{
	if (cyusb_common.dev.dev == del->dev && cyusb_common.dev.bus == del->bus && cyusb_common.dev.interface == del->interface) {
		if (cyusb_common.cb.onDeletion != NULL) {
			cyusb_common.cb.onDeletion(&cyusb_common.dev.info);
		}

		mutexLock(cyusb_common.mutex);
		usb_urbFree(drv, cyusb_common.pipeBulkIn, cyusb_common.urb);
		memset(&cyusb_common.dev, 0, sizeof(cyusb_common.dev));
		mutexUnlock(cyusb_common.mutex);
	}

	return 0;
}


static int cyhal_usb_handleCompletion(usb_driver_t *drv, usb_completion_t *completion, const char *data, size_t len)
{
	if (completion->pipeid != cyusb_common.pipeBulkIn) {
		return -1;
	}

	if (completion->err != 0) {
		cy_log_msg(CYLF_USB, CY_LOG_ERR, "USB transfer completed with error: %s (%d)\n", strerror(abs(completion->err)), completion->err);
		return -1;
	}

	bool pending = true;
	if (!atomic_compare_exchange_strong_explicit(&cyusb_common.rxPending, &pending, false, memory_order_relaxed, memory_order_relaxed)) {
		return -1;
	}

	if (cyusb_common.cb.onCompletion != NULL) {
		cyusb_common.cb.onCompletion(data, len);
	}

	return 0;
}


static int cyhal_usb_drvInit(usb_driver_t *drv, void *arg)
{
	int err = mutexCreate(&cyusb_common.mutex);
	if (err < 0) {
		cy_log_msg(CYLF_USB, CY_LOG_ERR, "could not create USB lock\n");
	}
	return err;
}


static int cyhal_usb_drvDestroy(usb_driver_t *drv)
{
	resourceDestroy(cyusb_common.mutex);
	return EOK;
}


static const usb_device_id_t cyusb_filters[] = {
	/*
	 * Sterling LWB5+ USB Dongle
	 * Enumerates as Remote Download for the host to download firmware onto it.
	 * After downloading the firmware, it enumerates as the 802.11 device.
	 */
	/* Remote Download Wireless Adapter */
	{ 0x04b4, 0xbd29, USBDRV_ANY, USBDRV_ANY, USBDRV_ANY },
	/* Cypress USB 802.11 Wireless Adapter */
	{ 0x04b4, 0x0bdc, USBDRV_ANY, USBDRV_ANY, USBDRV_ANY },
};


static usb_driver_t cyusb_driver = {
	.name = "cywusb",
	.handlers = {
		.insertion = cyhal_usb_handleInsertion,
		.deletion = cyhal_usb_handleDeletion,
		.completion = cyhal_usb_handleCompletion,
	},
	.ops = {
		.init = cyhal_usb_drvInit,
		.destroy = cyhal_usb_drvDestroy,
	},
	.filters = cyusb_filters,
	.nfilters = sizeof(cyusb_filters) / sizeof(cyusb_filters[0]),
};


static inline cy_rslt_t cyhal_usb_convert_result(ssize_t result, int err)
{
	return (result >= 0) ? CY_RSLT_SUCCESS : CYHAL_USB_RSLT_ERR_DEVICE_OP(abs(err));
}


cy_rslt_t cyhal_usb_init(cyhal_usb_t *obj)
{
	if (obj == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	if (obj->usb_priv != NULL) {
		cy_log_msg(CYLF_USB, CY_LOG_ERR, "usb is already initialized\n");
		return CY_RTOS_GENERAL_ERROR;
	}

	atomic_init(&cyusb_common.rxPending, false);

	if (cyusb_common.mutex != 0) {
		/* driver already started */
		obj->usb_priv = &cyusb_common;
		return CY_RSLT_SUCCESS;
	}

	int err = usb_driverThreadpoolSpawn(&cyusb_driver, CYHAL_USB_DRIVER_THREAD_PRIO, CYHAL_USB_DRIVER_THREADS, NULL, 0);
	if (err < 0) {
		cy_log_msg(CYLF_USB, CY_LOG_ERR, "failed to initialize USB driver\n");
		return cyhal_usb_convert_result(err, err);
	}

	obj->usb_priv = &cyusb_common;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cyhal_usb_deinit(cyhal_usb_t *obj)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	memset(&cyusb_common.cb, 0, sizeof(cyusb_common.cb));

	obj->usb_priv = NULL;

	return CY_RSLT_SUCCESS;
}


void cyhal_usb_set_device_insertion_cb(const cyhal_usb_t *obj, cyhal_usb_device_state_cb_t cb)
{
	cyusb_common.cb.onInsertion = cb;

	/* call the callback immediately if the device is already inserted */
	if (cyusb_common.dev.id != 0 && cb != NULL) {
		cb(&cyusb_common.dev.info);
	}
}


void cyhal_usb_set_device_deletion_cb(const cyhal_usb_t *obj, cyhal_usb_device_state_cb_t cb)
{
	cyusb_common.cb.onDeletion = cb;
}


void cyhal_usb_set_transfer_completion_cb(const cyhal_usb_t *obj, cyhal_usb_transfer_completion_cb_t cb)
{
	cyusb_common.cb.onCompletion = cb;
}


cy_rslt_t cyhal_usb_dl_cmd(const cyhal_usb_t *obj, uint8_t cmd, uint16_t wIndex, void *buffer, size_t buflen)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	usb_setup_packet_t setup = {
		.bmRequestType = REQUEST_DIR_DEV2HOST | REQUEST_TYPE_VENDOR | REQUEST_RECIPIENT_INTERFACE,
		.bRequest = cmd,
		.wValue = 0,
		.wIndex = wIndex,
		.wLength = buflen,
	};
	int err = usb_transferControl(&cyusb_driver, cyusb_common.pipeCtrl, &setup, buffer, buflen, usb_dir_in);
	return cyhal_usb_convert_result(err, err);
}


cy_rslt_t cyhal_usb_bulk_send(const cyhal_usb_t *obj, void *buffer, size_t *buflen)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	int err = usb_transferBulk(&cyusb_driver, cyusb_common.pipeBulkOut, buffer, *buflen, usb_dir_out);
	if (err < 0) {
		return CYHAL_USB_RSLT_ERR_DEVICE_OP(abs(err));
	}

	*buflen = (size_t)err;
	return CY_RSLT_SUCCESS;
}


cy_rslt_t cyhal_usb_ctrl_send(const cyhal_usb_t *obj, void *buffer, size_t *buflen)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	usb_setup_packet_t setup = {
		.bmRequestType = REQUEST_DIR_HOST2DEV | REQUEST_TYPE_CLASS | REQUEST_RECIPIENT_INTERFACE,
		.bRequest = 0,
		.wValue = 0,
		.wIndex = 0,
		.wLength = *buflen,
	};

	int err = usb_transferControl(&cyusb_driver, cyusb_common.pipeCtrl, &setup, buffer, *buflen, usb_dir_out);
	cy_rslt_t result = cyhal_usb_convert_result(err, err);
	if (result == CY_RSLT_SUCCESS) {
		*buflen = err;
	}

	return result;
}


cy_rslt_t cyhal_usb_ctrl_receive(const cyhal_usb_t *obj, void *buffer, size_t *buflen)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	usb_setup_packet_t setup = {
		.bmRequestType = REQUEST_DIR_DEV2HOST | REQUEST_TYPE_CLASS | REQUEST_RECIPIENT_INTERFACE,
		.bRequest = 1,
		.wValue = 0,
		.wIndex = 0,
		.wLength = *buflen,
	};

	int err = usb_transferControl(&cyusb_driver, cyusb_common.pipeCtrl, &setup, buffer, *buflen, usb_dir_in);
	cy_rslt_t result = cyhal_usb_convert_result(err, err);
	if (result == CY_RSLT_SUCCESS) {
		*buflen = err;
	}

	return result;
}


cy_rslt_t cyhal_usb_bulk_receive_schedule(const cyhal_usb_t *obj)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	bool pending = false;
	if (!atomic_compare_exchange_strong_explicit(&cyusb_common.rxPending, &pending, true, memory_order_relaxed, memory_order_relaxed)) {
		return CYHAL_USB_RSLT_ERR_DEVICE_OP(EALREADY);
	}

	int err = usb_transferAsync(&cyusb_driver, cyusb_common.pipeBulkIn, cyusb_common.urb, CYHAL_USB_MAX_BULK_SIZE, NULL);
	return CYHAL_USB_RSLT_ERR_DEVICE_OP(abs(err));
}


cy_rslt_t cyhal_usb_bulk_receive_abort(const cyhal_usb_t *obj)
{
	if (obj == NULL || obj->usb_priv == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	bool pending = true;
	if (!atomic_compare_exchange_strong_explicit(&cyusb_common.rxPending, &pending, false, memory_order_relaxed, memory_order_relaxed)) {
		return CYHAL_USB_RSLT_ERR_DEVICE_OP(EALREADY);
	}

	int err = usb_urbCancel(&cyusb_driver, cyusb_common.pipeBulkIn, cyusb_common.urb);
	return CYHAL_USB_RSLT_ERR_DEVICE_OP(abs(err));
}


#endif /* (CYBSP_WIFI_INTERFACE_TYPE == CYBSP_USB_INTERFACE) */
