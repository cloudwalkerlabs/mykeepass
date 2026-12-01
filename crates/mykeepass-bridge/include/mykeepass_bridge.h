#ifndef MYKEEPASS_BRIDGE_H
#define MYKEEPASS_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Submit status codes matching mykeepass_service::Submit */
#define MYKEEPASS_SUBMIT_ACCEPTED     0
#define MYKEEPASS_SUBMIT_BACKPRESSURE 1
#define MYKEEPASS_SUBMIT_INVALID_SIZE 2
#define MYKEEPASS_SUBMIT_STOPPED      3

/* Receive status codes */
#define MYKEEPASS_RECV_MESSAGE        0
#define MYKEEPASS_RECV_CLOSED         1
#define MYKEEPASS_RECV_ERROR          2

/* ScopedFile write modes matching mykeepass_service::platform::WriteMode */
#define MYKEEPASS_WRITE_CREATE_NEW    0
#define MYKEEPASS_WRITE_REPLACE       1

/* Operation and callback status codes */
#define MYKEEPASS_OK                  0
#define MYKEEPASS_ERR                (-1)

/* Owned outbound message buffer. Release exactly once with mykeepass_buffer_free. */
typedef struct MyKeePassBuffer {
    uint64_t handle;
    const uint8_t *ptr;
    size_t len;
} MyKeePassBuffer;

/* Diagnostic counts of live bridge-owned resources for lifecycle leak tests. */
typedef struct MyKeePassLiveCounts {
    uint64_t engines;
    uint64_t buffers;
    uint64_t files;
} MyKeePassLiveCounts;

/* Host cleanup barrier callback (optional; NULL pointer uses no-op cleanup). */
typedef struct MyKeePassCleanupCallbacks {
    void *user_data;
    int32_t (*finish_fn)(void *user_data);
    void (*drop_fn)(void *user_data);
} MyKeePassCleanupCallbacks;

/* Sink invoked synchronously by ScopedFile::read to copy bytes into Rust zeroizing storage. */
typedef int32_t (*MyKeePassReadSinkFn)(void *sink_ctx, const uint8_t *data, size_t len);

/* Host-implemented scoped file callbacks. */
typedef struct MyKeePassScopedFileCallbacks {
    void *user_data;
    int32_t (*read_fn)(void *user_data, void *sink_ctx, MyKeePassReadSinkFn sink_fn);
    int32_t (*write_atomic_fn)(void *user_data, const uint8_t *data, size_t len, uint8_t mode);
    void (*drop_fn)(void *user_data);
} MyKeePassScopedFileCallbacks;

/* Create an embedded engine. Returns a nonzero handle on success, or 0 on failure. */
uint64_t mykeepass_engine_create(const MyKeePassCleanupCallbacks *cleanup);

/* Destroy an engine handle, waking any blocked receiver and joining worker teardown.
 * Safe to call multiple times or with 0 (no-op). */
void mykeepass_engine_destroy(uint64_t engine_handle);

/* Synchronously submit bounded UTF-8 JSON-RPC bytes. Caller retains input buffer. */
int32_t mykeepass_engine_submit(
    uint64_t engine_handle,
    const uint8_t *bytes,
    size_t len
);

/* Block off the UI thread until the next outbound message arrives or the engine stops.
 * On MYKEEPASS_RECV_MESSAGE, release out_buffer->handle once via mykeepass_buffer_free. */
int32_t mykeepass_engine_receive(
    uint64_t engine_handle,
    MyKeePassBuffer *out_buffer
);

/* Release an owned outbound message buffer, deterministically zeroizing its bytes.
 * Safe to call with 0 or an already-freed handle (no-op). */
void mykeepass_buffer_free(uint64_t buffer_handle);

/* Register a trusted host ScopedFile for a live platform operation.
 * Writes the UTF-8 file handle token into out_token_buf (with trailing NUL if space permits)
 * and stores its byte length in *out_token_len. Disposes callbacks on failure. */
int32_t mykeepass_engine_register_file(
    uint64_t engine_handle,
    const uint8_t *operation_id,
    size_t operation_id_len,
    MyKeePassScopedFileCallbacks callbacks,
    uint8_t *out_token_buf,
    size_t out_token_cap,
    size_t *out_token_len
);

/* Write a sequential bounded binary upload chunk. Writes next offset to *out_next_offset. */
int32_t mykeepass_engine_write_binary(
    uint64_t engine_handle,
    const uint8_t *transfer_id,
    size_t transfer_id_len,
    uint64_t offset,
    const uint8_t *bytes,
    size_t len,
    uint64_t *out_next_offset
);

/* Read a bounded binary download chunk (returns MYKEEPASS_ERR in v1 until download DTOs exist).
 * On MYKEEPASS_OK, release out_buffer->handle once via mykeepass_buffer_free. */
int32_t mykeepass_engine_read_binary(
    uint64_t engine_handle,
    const uint8_t *transfer_id,
    size_t transfer_id_len,
    uint64_t offset,
    uint32_t max_bytes,
    MyKeePassBuffer *out_buffer
);

/* Return live resource handle counts across the bridge for lifecycle leak verification. */
MyKeePassLiveCounts mykeepass_live_counts(void);

#ifdef __cplusplus
}
#endif

#endif /* MYKEEPASS_BRIDGE_H */
