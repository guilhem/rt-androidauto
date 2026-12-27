#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
mkdir -p .deps/mbedtls
curl -fsSL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 -o .deps/mbed.tar.bz2
echo "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b  .deps/mbed.tar.bz2" | sha256sum -c -
tar -xjf .deps/mbed.tar.bz2 --strip-components=1 -C .deps/mbedtls
