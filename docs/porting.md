# Porting

## Required platform seams

Linux applications can include `rtaa/linux_socket.h` and pass a connected stream socket to `rtaa_linux_socket_adopt`. Initialize the caller-owned context with `rtaa_linux_socket owner = RTAA_LINUX_SOCKET_INIT` and keep its address stable until close. Success transfers the descriptor to the transport. Failure leaves the descriptor with the caller. Reads and writes use monotonic deadlines and preserve the descriptor's blocking mode. A timeout returns zero progress. EOF or disconnect returns `RTAA_EIO` after queued input is consumed. To interrupt I/O from another thread, call the transport's `cancel` callback, join the I/O worker, then close on the owner thread. Serialize close and reuse against every callback. Bluetooth bootstrap, Wi-Fi setup, peer selection and opening the TCP connection belong to the application.

Implement `rtaa_transport` for bounded reads, partial writes, cancellation, close and a monotonic clock. A return of zero means no progress; the write-all helper treats it as timeout to avoid an unbounded busy loop. Negative values are SDK error codes. The port must interrupt pending I/O when cancelled and must report physical disconnection, with `RTAA_EDETACHED` when it can tell that the device left. The application can then start fresh even if another device is already plugged in. `rtaa_receiver_poll` reads at most 2,048 bytes per call; event-driven ports may call `rtaa_receiver_feed` directly and call poll for deadlines and heartbeat.

AOA uses `rtaa_usb_control` rather than a USB-stack header. Map requests 51/52/53 directly, return the actual data length, and pass all six NUL-terminated identity strings. Preserve physical port identity across accessory re-enumeration; VID/PID is insufficient. After the accessory returns, pass the complete USB configuration descriptor to `rtaa_aoa_bind`. Bulk endpoints must belong to a single alternate-zero FF/FF/00 accessory interface. Audio-only accessory IDs are rejected. USB detach must call `rtaa_aoa_detach` and retire any receiver. `rtaa_aoa` must be zero-initialized before first use.

Create one receiver with a service registry, desired geometry, media callbacks, transport and TLS configuration. Channel IDs are chosen by the product and are serialized in discovery; keep them unique and nonzero. Set an ID to zero to disable that service. Do not enable a media service without real start/data/stop callbacks. The product must implement H.264 decoder lifecycle, PCM mixing/volume/ducking, capture and hardware ownership.

## Vehicle state

Only the product knows whether the vehicle is parked. Call `rtaa_receiver_driving()` from the receiver owner thread whenever that changes. Reporting before the session starts is allowed. The receiver keeps the last value and sends it at each subscription, so the application does not schedule this sensor itself. If it supplies `sensor_start` for other sensors, that callback must still return zero for type 13.

A new receiver starts with `RTAA_DRIVING_RESTRICTED`, which limits everything except voice. Use `RTAA_DRIVING_UNRESTRICTED` only while a trusted signal shows that the vehicle is parked. A speed of zero is insufficient if the value can be stale or replaced by a default. Restrict again when the signal disappears. Report the current state to each new receiver.

## TLS and credentials

A CMake parent that already builds Mbed TLS 4.1 can set `RTAA_MBEDTLS_TARGET` to that target before adding the SDK. The target must export its headers and configuration definitions and provide the TLS, X.509 and crypto symbols. This lets both protocol libraries in one process share one TLS configuration. Standalone builds retain the source-directory and system-library options.

For Mbed TLS, use the matching TF-PSA-Crypto library and leave both session random fields null. The [embedded profiles](tls-backends.md) require a platform entropy driver and UTC clock. For BearSSL, provide a cryptographically secure session random callback.

`rtaa_tls_create` requires a matching private key and certificate. PEM lengths include the trailing NUL. Use an application credential provider to load these bytes and keep secrets out of logs and Git. The selected TLS backend retains the identity; application configuration pointers still need a well-defined lifetime. Destroy the receiver on disconnect; TLS state and byte queues are zeroed during destruction.

The default policy verifies a hostname and CA. For the Android Auto CA policy, provide only the Google Automotive Link root. For CA plus pin, require the provisioned SHA-256 digest of the entire DER leaf **and** successful CA verification. Only the legacy callback configuration without CA or hostname selects pin-only trust. See [the full policy contract](../include/rtaa/tls.h).

BearSSL uses caller-allocated session storage. Budget separately for Mbed TLS internal allocations if using that backend.

## Memory and scheduling

Use `rtaa_receiver_storage_size` and `rtaa_tls_storage_size` to measure wrapper storage on the target ABI. Receiver storage includes a 64 KiB control message assembly, a bounded frame parser and plaintext/ciphertext/send buffers. Add each enabled channel's configured capacity; a video capacity of 512 KiB is a starting point, not a measured phone requirement. Nonvideo messages normally fit in 16–32 KiB. `memory_limit` rejects a configuration whose wrapper-plus-assembly requirement exceeds it and checks arithmetic overflow.

Synchronous protobuf encoding writes into the receiver's transmit fragment buffer. Microphone transmission uses an eight-byte timestamp prefix and assembles fragments in the same buffer. The receiver owner serializes these operations. Provision at least 32 KiB worker stack and measure high-water usage on hardware. Media data is borrowed during callbacks; asynchronous consumers must copy or enqueue to buffers they own. The portable core makes no assumption about DMA alignment or cache maintenance.

With the D213 toolchains and `-fstack-usage`, GCC reports a 112-byte static frame for `send_pb` on both platforms. On revision `7cfc9a3` the same configurations report 4,240 bytes on Luban Linux and 4,192 bytes on Luban-Lite. These measurements cover the encoder wrapper's own stack frame. TLS, nanopb callees and platform callbacks contribute to the worker's peak stack usage.

The optional RT-Thread port calls RT-Thread only from `port/rtthread`. Its clock extends unsigned 32-bit ticks across wrap and must be sampled at least once per wrap period. The core itself uses no RT-Thread API. No threads are created by this minimal port; the product owns the worker, mailbox and all calls to the receiver.

## Display geometry

For 1280×720 full frames, set total margins to 256×120 for a 1024×600 FULLSCREEN viewport, or 512×120 for a 768×600 FUSION viewport. The decoder must first receive the entire frame; the product crops symmetric margins and scales into the viewport. `rtaa_touch_map` maps viewport pixels into the full-frame coordinate space and rejects pixels outside it, including the right LVGL strip. Actual phone margin interpretation remains unverified.

The geometry is immutable for one receiver. To switch modes, complete shutdown and hardware release, destroy the old receiver, and create a new receiver with the requested geometry. A product must preserve pointer release/capture semantics when a touch crosses the viewport boundary. Unsupported phone geometry must be reported explicitly; it must not silently reuse a mismatched touch transform.
