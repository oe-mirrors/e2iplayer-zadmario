# -*- coding: utf-8 -*-
# pycurl for the plugin: "from ...libs.e2ipycurl import pycurl"
#
# On Python 2.7 (VTi) the setup can put a pycurl.so with a current libcurl / OpenSSL from the binary feed
# into this directory; the images' own one is years old (no TLS 1.3 on VTi 15, blocked by Cloudflare).
# It is only used here - python-pycurl of the image stays as it is for the other plugins.
from __future__ import absolute_import
import sys

OWN = False  # the pycurl.so of this directory is the one in use
try:
    if sys.version_info[0] != 2:
        raise ImportError('Python 2.7 only')
    from . import pycurl
    OWN = True
except Exception:
    import pycurl  # ImportError without any pycurl: the caller handles it
