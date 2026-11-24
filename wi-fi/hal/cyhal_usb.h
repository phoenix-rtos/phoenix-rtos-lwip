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

#ifndef PHOENIX_CYHAL_USB_H_
#define PHOENIX_CYHAL_USB_H_

#include "cy_result.h"
#include "cyabs_rtos.h"
#include "cyhal_hw_types.h"

#define CYHAL_USB_RSLT_ERR_DEVICE_OP(err) CY_RSLT_CREATE(CY_RSLT_TYPE_ERROR, CYHAL_RSLT_MODULE_USB, err)


/** USB Device information */
typedef struct {
	uint32_t vid, pid;
} cyhal_usb_devinfo_t;


/** Callback handler for the events for USB Device */
typedef void (*cyhal_usb_device_state_cb_t)(cyhal_usb_devinfo_t *info);


/** Callback handler for the transfer completion event for BULK IN endpoint */
typedef void (*cyhal_usb_transfer_completion_cb_t)(const void *buffer, size_t buflen);


/** Initialize the USB peripheral.
 *
 * @param[out] obj The USB object
 * @param[in] path USB device path
 * @return The status of the init request
 */
cy_rslt_t cyhal_usb_init(cyhal_usb_t *obj);


/** Deinitialize the USB peripheral.
 *
 * @param[in,out] obj The USB object
 * @return The status of the deinit request
 */
cy_rslt_t cyhal_usb_deinit(cyhal_usb_t *obj);


/** Set the USB device insertion callback.
 *
 * @param[in,out] obj The USB object
 * @param[in] cb The callback function
 */
void cyhal_usb_set_device_insertion_cb(const cyhal_usb_t *obj, cyhal_usb_device_state_cb_t cb);


/** Set the USB device deletion callback.
 *
 * @param[in,out] obj The USB object
 * @param[in] cb The callback function
 */
void cyhal_usb_set_device_deletion_cb(const cyhal_usb_t *obj, cyhal_usb_device_state_cb_t cb);


/** Set the USB transfer completion callback.
 *
 * BULK IN transfers can be scheduled with cyhal_usb_bulk_receive_schedule
 *
 * @param[in,out] obj The USB object
 * @param[in] cb The callback function
 */
void cyhal_usb_set_transfer_completion_cb(const cyhal_usb_t *obj, cyhal_usb_transfer_completion_cb_t cb);


/** Send a download command to the control endpoint (EP0) and wait for the result.
 *
 * @param[in] obj The USB object
 * @param cmd command number
 * @param[out] buffer buffer to store the response in, should be at least buflen size
 * @param buflen length of the buffer
 * @return The status of the cmd request
 */
cy_rslt_t cyhal_usb_dl_cmd(const cyhal_usb_t *obj, uint8_t cmd, uint16_t wIndex, void *buffer, size_t buflen);


/** Write data to the control endpoint (EP0) and wait for the result.
 *
 * @param[in] obj The USB object
 * @param[in] buffer buffer to send, should be at least buflen size
 * @param buflen length of buffer
 * @return The status of ctrl send
 */
cy_rslt_t cyhal_usb_ctrl_send(const cyhal_usb_t *obj, void *buffer, size_t *buflen);


/** Read data from the control endpoint (EP0)
 *
 * @param[in] obj The USB object
 * @param[out] buffer buffer to receive into, should be at least buflen size
 * @param buflen length of buffer
 * @return The status of ctrl receive
 */
cy_rslt_t cyhal_usb_ctrl_receive(const cyhal_usb_t *obj, void *buffer, size_t *buflen);



/** Write data to the BULK endpoint and wait for the result.
 *
 * @param[in] obj The USB object
 * @param[in] buffer buffer to send, should be at least buflen size
 * @param buflen length of buffer
 * @return The status of bulk send
 */
cy_rslt_t cyhal_usb_bulk_send(const cyhal_usb_t *obj, void *buffer, size_t *buflen);


/** Schedule a read operation on the BULK endpoint.
 *
 * The result of the operation can be observed using the transfer completion callback.
 *
 * @param[in] obj The USB object
 * @return The status of the read operation schedule
 */
cy_rslt_t cyhal_usb_bulk_receive_schedule(const cyhal_usb_t *obj);


/** Abort a scheduled BULK read operation.
 *
 * @param[in] obj The USB object
 * @return The status of the read operation abort
 */
cy_rslt_t cyhal_usb_bulk_receive_abort(const cyhal_usb_t *obj);


#endif /* PHOENIX_CYHAL_USB_H_ */
