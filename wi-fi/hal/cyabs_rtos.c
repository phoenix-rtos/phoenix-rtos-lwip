/*
 * Phoenix-RTOS --- LwIP port
 *
 * LwIP Wi-Fi
 *
 * Copyright 2021, 2025 Phoenix Systems
 * Author: Ziemowit Leszczynski, Julian Uziembło
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "lwip/sys.h"

#include "cyabs_rtos.h"
#include "cy_log.h"

#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#include <lf-fifo.h>


cy_rslt_t cy_rtos_create_thread(cy_thread_t *thread, cy_thread_entry_fn_t entry_function,
		const char *name, void *stack, uint32_t stack_size,
		cy_thread_priority_t priority, cy_thread_arg_t arg)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_create_thread (thread=%p name=%s stack=%p stack_size=%u priority=%d)\n",
			thread, name, stack, stack_size, priority);

	if (thread == NULL)
		return CY_RTOS_BAD_PARAM;

	/* NOTE: user stack is not supported */
	if (stack != NULL)
		return CY_RTOS_BAD_PARAM;

	memset(thread, 0, sizeof(*thread));

	if (sys_thread_opt_new(name, entry_function, arg, stack_size, priority, thread) < 0)
		return CY_RTOS_NO_MEMORY;

	return CY_RSLT_SUCCESS;
}


void cy_rtos_exit_thread(void)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_exit_thread\n");

	/* nothing to do */
}


cy_rslt_t cy_rtos_terminate_thread(cy_thread_t *thread)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_ERR, "cy_rtos_terminate_thread (thread=%p) - not implemented!\n", thread);

	/* TODO */

	return CY_RTOS_GENERAL_ERROR;
}


cy_rslt_t cy_rtos_join_thread(cy_thread_t *thread)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_join_thread (thread=%p)\n", thread);

	if (thread == NULL) {
		return CY_RTOS_BAD_PARAM;
	}

	if (*thread == 0) {
		return CY_RSLT_SUCCESS;
	}

	if (sys_thread_join(*thread) < 0) {
		return CY_RTOS_GENERAL_ERROR;
	}

	memset(thread, 0, sizeof(*thread));

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_init_mutex2(cy_mutex_t *mutex, bool recursive)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_init_mutex2 (mutex=%p recursive=%u)\n", mutex, recursive);

	// TODO: support recursive mutex
	if (mutex == NULL)
		return CY_RTOS_BAD_PARAM;

	if (mutexCreate(mutex) < 0)
		return CY_RTOS_NO_MEMORY;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_get_mutex(cy_mutex_t *mutex, cy_time_t timeout_ms)
{
	if (mutex == NULL)
		return CY_RTOS_BAD_PARAM;

	if (timeout_ms == 0) {
		if (mutexTry(*mutex) == 0)
			return CY_RSLT_SUCCESS;
	}
	else if (timeout_ms == CY_RTOS_NEVER_TIMEOUT) {
		if (mutexLock(*mutex) == 0)
			return CY_RSLT_SUCCESS;
	}
	else {
		// TODO: optimize
		cy_time_t waited_ms = 0;

		while (timeout_ms > waited_ms) {
			if (mutexTry(*mutex) == 0)
				return CY_RSLT_SUCCESS;

			waited_ms += 1;
			usleep(1000);
		}
	}

	return CY_RTOS_TIMEOUT;
}


cy_rslt_t cy_rtos_set_mutex(cy_mutex_t *mutex)
{
	if (mutex == NULL)
		return CY_RTOS_BAD_PARAM;

	if (mutexUnlock(*mutex) < 0)
		return CY_RTOS_GENERAL_ERROR;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_deinit_mutex(cy_mutex_t *mutex)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_deinit_mutex (mutex=%p)\n", mutex);

	if (mutex == NULL)
		return CY_RTOS_BAD_PARAM;

	resourceDestroy(*mutex);

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_init_semaphore(cy_semaphore_t *semaphore, uint32_t maxcount, uint32_t initcount)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_init_semaphore (semaphore=%p maxcount=%u initcount=%u)\n",
			semaphore, maxcount, initcount);

	if (semaphore == NULL)
		return CY_RTOS_BAD_PARAM;

	memset(semaphore, 0, sizeof(*semaphore));

	if (mutexCreate(&semaphore->mutex) != EOK)
		return CY_RTOS_NO_MEMORY;

	if (condCreate(&semaphore->cond) != EOK) {
		resourceDestroy(semaphore->mutex);
		semaphore->mutex = 0;
		return CY_RTOS_NO_MEMORY;
	}

	semaphore->m = maxcount;
	semaphore->v = initcount;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_get_semaphore(cy_semaphore_t *semaphore, cy_time_t timeout_ms, bool in_isr)
{
	// NOTE: ignore in_isr (we don't use semaphores in ISR)
	int err = EOK;
	time_t timeout = 0, now, when = 0;

	if (semaphore == NULL || semaphore->cond == 0 || semaphore->mutex == 0)
		return CY_RTOS_BAD_PARAM;

	if (timeout_ms && timeout_ms != CY_RTOS_NEVER_TIMEOUT) {
		gettime(&now, NULL);
		timeout = timeout_ms * 1000;
		when = now + timeout;
	}

	mutexLock(semaphore->mutex);

	for (;;) {
		if (semaphore->v > 0) {
			--semaphore->v;
			break;
		}

		if (timeout_ms == 0) {
			err = -ETIME;
			break;
		}

		if ((err = condWait(semaphore->cond, semaphore->mutex, timeout)) == -ETIME)
			break;

		if (err < 0 && err != -ETIME) {
			break;
		}

		if (timeout) {
			gettime(&now, NULL);

			if (now >= when)
				timeout = 1;
			else
				timeout = when - now;
		}
	}

	mutexUnlock(semaphore->mutex);

	return (err == EOK ? CY_RSLT_SUCCESS : CY_RTOS_TIMEOUT);
}


cy_rslt_t cy_rtos_set_semaphore(cy_semaphore_t *semaphore, bool in_isr)
{
	// NOTE: ignore in_isr (we don't use semaphores in ISR)
	if (semaphore == NULL || semaphore->cond == 0 || semaphore->mutex == 0)
		return CY_RTOS_BAD_PARAM;

	mutexLock(semaphore->mutex);

	if (semaphore->v < semaphore->m) {
		condSignal(semaphore->cond);
		++semaphore->v;
	}

	mutexUnlock(semaphore->mutex);

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_deinit_semaphore(cy_semaphore_t *semaphore)
{
	cy_log_msg(CYLF_RTOS, CY_LOG_DEBUG, "cy_rtos_deinit_semaphore (semaphore=%p)\n", semaphore);

	if (semaphore == NULL || semaphore->cond == 0 || semaphore->mutex == 0) {
		return CY_RTOS_BAD_PARAM;
	}

	if (semaphore->mutex != 0) {
		resourceDestroy(semaphore->mutex);
	}
	if (semaphore->cond != 0) {
		resourceDestroy(semaphore->cond);
	}

	memset(semaphore, 0, sizeof(*semaphore));

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_get_time(cy_time_t *tval)
{
	struct timespec tp;

	if (tval == NULL)
		return CY_RTOS_BAD_PARAM;

	if (clock_gettime(CLOCK_MONOTONIC, &tp) < 0)
		return CY_RTOS_GENERAL_ERROR;

	*tval = tp.tv_sec * 1000 + tp.tv_nsec / 1000000;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_delay_milliseconds(cy_time_t num_ms)
{
	if (usleep(num_ms * 1000) < 0)
		return CY_RTOS_GENERAL_ERROR;

	return CY_RSLT_SUCCESS;
}


static inline bool cy_rtos_queue_is_power_of_2(size_t n)
{
	return (n != 0) && (n & (n - 1)) == 0;
}


cy_rslt_t cy_rtos_queue_init(cy_queue_t *queue, size_t length, size_t itemsize)
{
	size_t size = length * itemsize;

	if (queue == NULL || size < 2 || !cy_rtos_queue_is_power_of_2(size)) {
		return CY_RTOS_BAD_PARAM;
	}

	queue->fifo.data = malloc(size);
	if (queue->fifo.data == NULL) {
		return CY_RTOS_NO_MEMORY;
	}

	lf_fifo_init(&queue->fifo, queue->fifo.data, size);
	queue->itemsz = itemsize;

	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_put(cy_queue_t *queue, const void *item_ptr)
{
	if (lf_fifo_free(&queue->fifo) < queue->itemsz) {
		return CY_RTOS_QUEUE_FULL;
	}
	return lf_fifo_push_many(&queue->fifo, item_ptr, queue->itemsz) == 0 ? CY_RTOS_QUEUE_FULL : CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_get(cy_queue_t *queue, void *item_ptr)
{
	if (lf_fifo_used(&queue->fifo) < queue->itemsz) {
		return CY_RTOS_QUEUE_EMPTY;
	}
	return lf_fifo_pop_many(&queue->fifo, item_ptr, queue->itemsz) == 0 ? CY_RTOS_QUEUE_EMPTY : CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_count(cy_queue_t *queue, size_t *num_waiting)
{
	*num_waiting = (lf_fifo_used(&queue->fifo)) / queue->itemsz;
	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_space(cy_queue_t *queue, size_t *num_spaces)
{
	*num_spaces = lf_fifo_free(&queue->fifo) / queue->itemsz;
	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_reset(cy_queue_t *queue)
{
	lf_fifo_init(&queue->fifo, queue->fifo.data, queue->fifo.size);
	return CY_RSLT_SUCCESS;
}


cy_rslt_t cy_rtos_queue_deinit(cy_queue_t *queue)
{
	if (queue->fifo.data != NULL) {
		free(queue->fifo.data);
	}
	memset(queue, 0, sizeof(*queue));
	return CY_RSLT_SUCCESS;
}
