# SPDX-License-Identifier: GPL-3.0-or-later
# The package scanner is the sole owner. Applications add include paths and
# adapters but must never invoke this SConscript a second time.
import os
from building import *

cwd = GetCurrentDir()
objs = []
if GetDepend('LPKG_USING_RT_ANDROIDAUTO'):
    try:
        include = GetConfigValue('RTAA_MBEDTLS_INCLUDE').strip('"')
    except KeyError:
        include = ''
    if not include:
        raise RuntimeError('Set RTAA_MBEDTLS_INCLUDE to the linked Mbed TLS 4.1 include directory')
    if not os.path.isabs(include):
        include = os.path.join(os.environ.get('AIC_ROOT') or Dir('#').abspath, include)
    if not os.path.isfile(os.path.join(include, 'mbedtls', 'ssl.h')):
        raise RuntimeError('rt-androidauto requires Mbed TLS 4.1 headers; set RTAA_MBEDTLS_INCLUDE and link the matching libraries')
    # A release source tree keeps PSA headers separate. Installed SDKs merge them.
    headers = [include]
    if not os.path.isfile(os.path.join(include, 'psa', 'crypto.h')):
        psa = os.path.join(os.path.dirname(os.path.normpath(include)), 'tf-psa-crypto')
        if not os.path.isfile(os.path.join(psa, 'include', 'psa', 'crypto.h')):
            raise RuntimeError('Missing TF-PSA-Crypto headers for Mbed TLS 4.1')
        headers += [os.path.join(psa, 'include'), os.path.join(psa, 'drivers', 'builtin', 'include')]
    src = [f for f in Glob('src/*.c') if os.path.basename(str(f)) != 'tls_bearssl.c']
    src += Glob('generated/*.c') + Glob('third_party/nanopb/*.c')
    if GetDepend('RTAA_PORT_RTTHREAD'):
        src += Glob('port/rtthread/*.c')
    if GetDepend('RTAA_PORT_LWIP_SOCKET'):
        src += Glob('port/lwip/*.c')
    objs = DefineGroup('rt-androidauto', src, depend=['LPKG_USING_RT_ANDROIDAUTO'],
                       CPPPATH=[cwd + '/include'],
                       LOCAL_CPPPATH=[cwd + '/generated', cwd + '/third_party/nanopb'] + headers,
                       LOCAL_CCFLAGS=' -std=c11')
Return('objs')
