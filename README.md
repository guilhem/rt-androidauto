# rt-androidauto

Build an Android Auto receiver into embedded firmware with a portable C11 library. It delivers H.264 video and PCM audio to your application and sends touch, key, microphone and sensor data back to the phone. You supply the transport, media devices and user interface.

[简体中文](README.zh-CN.md) · [Windows CE adapter](https://github.com/guilhem/rt-androidauto-wince) · [Media Nav firmware](https://github.com/guilhem/medianav-firmware) · Fork of [boa-z/rt-androidauto](https://github.com/boa-z/rt-androidauto)

## Install the Linux SDK

Build the SDK and run a display geometry check without a phone or credentials. You need CMake 3.21+, a C11 compiler and the [Mbed TLS 4.1.2 release archive](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2) that includes `tf-psa-crypto/` and `framework/`. Extract it beside your checkout. Run these commands from the repository root.

```sh
export MBEDTLS_SOURCE="$PWD/../mbedtls-4.1.2"
cmake -S . -B build/sdk \
  -DRTAA_TESTS=OFF \
  -DRTAA_MBEDTLS_SOURCE="$MBEDTLS_SOURCE" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$PWD/prefix"
cmake --build build/sdk --target install -j4
cmake -S examples/installed -B build/consumer \
  -DCMAKE_PREFIX_PATH="$PWD/prefix"
cmake --build build/consumer
build/consumer/receiver-geometry
```

The [example](examples/installed) uses only the installed headers and library. Look for the SDK version followed by `Android Auto viewport 1280 x 720` and a zero exit status.

In your CMake project, use [`find_package(rtandroidauto CONFIG REQUIRED)`](examples/installed/CMakeLists.txt) and link `rtandroidauto::core`. You can also query pkg-config.

```sh
PKG_CONFIG_PATH="$PWD/prefix/lib/pkgconfig" \
  pkg-config --cflags --libs rtandroidauto
```

| Need | Option |
| --- | --- |
| Shared library on Linux | `-DRTAA_SHARED=ON` (the default is static) |
| Compatible system Mbed TLS | Omit `RTAA_MBEDTLS_SOURCE` |
| TLS target built by your product | `RTAA_MBEDTLS_TARGET` with `RTAA_INSTALL=OFF` |
| Static package that uses an installed TLS target | `RTAA_MBEDTLS_TARGET`, `RTAA_MBEDTLS_PACKAGE` and `RTAA_MBEDTLS_PC_LIBS` |
| Version stamp for a source archive | `RTAA_SOURCE_REVISION`, otherwise `rtaa_build_git_sha()` returns `unknown` |

Tests and installation default to off when the SDK is a subproject. The SDK version is independent of the AAP and product IPC versions. The API and ABI may change between 0.x versions, so rebuild consumers for each one.

## Integrate the receiver

The receiver handles Android Open Accessory (AOA) negotiation, Android Auto Protocol (AAP) framing, TLS 1.2 and service discovery. Your application connects the transport and handles both directions of the media session.

```mermaid
flowchart TB
    phone[Android phone] <--> transport[Your USB or TCP transport]
    transport <--> core[RT receiver]
    core --> playback[Video and audio]
    input[Controls and sensors] --> core
```

Start with [core.h](include/rtaa/core.h), [tls.h](include/rtaa/tls.h) and [receiver.h](include/rtaa/receiver.h).

1. Fill `rtaa_receiver_config` with a bounded byte transport, TLS credentials and trust policy, your media callbacks and one channel entry per enabled service.
2. Call `rtaa_receiver_create`, then `rtaa_receiver_start`.
3. Call `rtaa_receiver_poll` regularly from one session worker. Event-driven ports can pass bytes to `rtaa_receiver_feed` and keep polling for deadlines.
4. To end a connected session, call `rtaa_receiver_shutdown` and keep polling until the session closes or fails. Release the receiver with `rtaa_receiver_destroy`.

The application serializes all API calls. Media callbacks consume or queue borrowed buffers before returning, and a media sink error ends the session without acknowledging the data. The core creates no threads and leaves USB host ownership, H.264 decoding and audio hardware to the product.

Channel IDs come from your registry and may be noncontiguous. A role's ordinal is never its wire channel ID.

A new receiver starts with `RTAA_DRIVING_RESTRICTED`. Use `rtaa_receiver_driving` to relax restrictions only while a trusted signal shows the vehicle is parked. Restore restrictions if the signal disappears. The receiver reports the current state at subscription. See [vehicle state](docs/porting.md#vehicle-state).

Related guides cover [porting and memory budgets](docs/porting.md), [bounded reconnection and input lifecycles](docs/connection-lifecycle.md), [keyframe recovery and mixed input](docs/protocol-compatibility.md#video-recovery-and-mixed-input), [navigation and phone status](docs/navigation-phone.md), [media information](docs/media-information.md) and [wired extensions](docs/wired-extensions.md).

For extended Service Discovery, set `vehicle_model`, `vehicle_year`, `vehicle_id` and `software_build` together, each 1 to 95 bytes, and keep the strings alive for the session. Leave all four null for the original wire format. Use a non-sensitive identifier during development.

## Port to your platform

| Platform need | Starting point |
| --- | --- |
| Connected stream socket on Linux | [linux_socket.h](include/rtaa/linux_socket.h) |
| RT-Thread allocator and clock | [rtthread.h](include/rtaa/rtthread.h) |
| lwIP TCP on RT-Thread | [lwip_socket.h](include/rtaa/lwip_socket.h) |
| Wireless Bluetooth bootstrap | [wireless.h](include/rtaa/wireless.h) and its [profile](docs/wireless.md) |
| Windows CE 6 stream driver | [rt-androidauto-wince](https://github.com/guilhem/rt-androidauto-wince) |
| Another OS or USB stack | Implement `rtaa_transport` and, for AOA, `rtaa_usb_control` as described in [Porting](docs/porting.md) |
| D213 with Luban-Lite | [Integration preparation](docs/luban-lite-integration.md) |

### Choose a TLS backend

Mbed TLS 4.1 is the default. [BearSSL 0.6](https://bearssl.org/) builds the library without Mbed TLS. Set `BEARSSL_SOURCE` to its absolute source directory and use a fresh build directory.

```sh
cmake -S . -B build/bear \
  -DRTAA_TLS_BACKEND=bearssl \
  -DRTAA_BEARSSL_SOURCE="$BEARSSL_SOURCE" \
  -DRTAA_TESTS=OFF
cmake --build build/bear -j4
```

With Mbed TLS, leave `rtaa_tls_config.random` and `random_ctx` null because PSA owns entropy. BearSSL requires a secure random callback. The [TLS guide](docs/tls-backends.md) covers embedded profiles, clock and memory requirements, and migration from Mbed TLS 2.x or 3.x.

### Credentials

Your application provides the head-unit certificate, private key, UTC clock and peer trust policy. No production credentials ship with the SDK. Keep keys out of logs and Git.

The test data includes a [public JVC Kenwood head-unit identity](tests/data/README.md), private key included, published by OpenCarDev for local interoperability testing. It belongs to a third party and must not be shipped as a product credential.

## Supported scope

| Area | Evidence |
| --- | --- |
| Protocol and session logic | Host tests of the production sources with a simulated phone |
| D213 Linux, `compat` profile | [Upstream operator report of 2026-12-15](docs/protocol-compatibility.md) with Android Auto 18.1. USB opened video and media channels. Wireless WPP 6.0 startup, display and touch were confirmed. It predates later runtime changes. |
| RT-Thread boards, DHU, automatic switching between projection protocols | Acceptance still open |

Protocol negotiation accepts AAP 1.1 through 1.7 and does not imply every feature of those versions. See the [capability matrix](docs/delivery-status.md) before relying on a feature.

## Build and test

The tests need Mbed TLS 4.1 for the simulated phone and a C++ compiler for the public header check.

```sh
cmake -S . -B build/test \
  -DRTAA_MBEDTLS_SOURCE="$MBEDTLS_SOURCE" \
  -DCMAKE_BUILD_TYPE=Debug
cmake --build build/test -j4
ctest --test-dir build/test --output-on-failure
```

- To test BearSSL, add `-DRTAA_TLS_BACKEND=bearssl -DRTAA_BEARSSL_SOURCE="$BEARSSL_SOURCE"` and use a fresh directory.
- On Linux, `-DRTAA_SANITIZERS=ON` instruments the SDK, nanopb and Mbed TLS with ASan and UBSan.
- With a Visual Studio generator, pass `--config Debug` to the build and `-C Debug` to CTest. MinGW with Ninja also works.
- The [Windows CE MIPS harness](tests/wince/testing.md) runs tests under emulation.

The nanopb 0.4.9.1 runtime and generated message definitions are included. Python is needed only for regeneration and independent schema checks. The schema check requires [open-android-auto](https://github.com/mrmees/open-android-auto) at commit `61eab61c5f9968154ff1a80faa8c0a427b208479`.

```sh
python -m pip install -r requirements-dev.txt
python scripts/generate-proto.py --check
python scripts/check-format.py
python scripts/verify-protocol.py \
  --upstream /path/to/open-android-auto
```

Host results say nothing about hardware timing, USB cancellation latency or audio routing. See [testing](docs/testing.md).

## More documentation

[Architecture](docs/architecture.md) · [Protocol profile and incomplete features](docs/protocol-compatibility.md) · [Format and Doxygen checks](docs/code-formatting.md) · [Upstream research](docs/upstream-research.md) · [Contributing](CONTRIBUTING.md) · [Security reports](SECURITY.md)

## License

The combined SDK is distributed under [GPL-3.0-only](LICENSE). The nanopb and protocol source notices are retained in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
