#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
mkdir -p .deps/mbedtls
curl -fsSL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.2/mbedtls-4.1.2.tar.bz2 -o .deps/mbed.tar.bz2
echo "392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126  .deps/mbed.tar.bz2" | sha256sum -c -
tar -xjf .deps/mbed.tar.bz2 --strip-components=1 -C .deps/mbedtls
