# -*- coding: utf-8 -*-
# Test of the feed's pycurl.so (Python 2.7), run in the directory it lies in:
#   test-pycurl.py <pycurl version> <curl version> <OpenSSL version>
# The requests use the options of the plugin (libs/pCommon.py getPageWithPyCurl).
# No assert: VTi runs Python with PYTHONOPTIMIZE, which leaves those lines out.
from __future__ import print_function

import os
import ssl  # noqa: F401 - the image's own OpenSSL in the same process, as in enigma2
import sys
import threading

sys.path.insert(0, os.getcwd())

import pycurl  # noqa: E402

try:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer
except ImportError:
    from http.server import BaseHTTPRequestHandler, HTTPServer


def check(ok, info):
    if not ok:
        sys.exit('failed: %r' % (info,))


class Handler(BaseHTTPRequestHandler):
    def _answer(self, body):
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Set-Cookie', 'e2i=1; path=/')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._answer(('GET %s %s' % (self.path, self.headers.get('X-Test'))).encode())

    def do_POST(self):
        self._answer(b'POST ' + self.rfile.read(int(self.headers['Content-Length'])))

    def log_message(self, *args):
        pass


def request(url, **opts):
    body = []
    c = pycurl.Curl()
    c.setopt(pycurl.URL, url)
    c.setopt(pycurl.NOSIGNAL, 1)
    c.setopt(pycurl.CONNECTTIMEOUT, 20)
    c.setopt(pycurl.TIMEOUT, 60)
    c.setopt(pycurl.FOLLOWLOCATION, 1)
    c.setopt(pycurl.ACCEPT_ENCODING, 'gzip, deflate')
    c.setopt(pycurl.WRITEFUNCTION, body.append)
    for name, value in opts.items():
        c.setopt(getattr(pycurl, name), value)
    c.perform()
    code = c.getinfo(pycurl.HTTP_CODE)
    c.close()
    return code, b''.join(body)


print(pycurl.version)
for part in ('PycURL/' + sys.argv[1], 'libcurl/' + sys.argv[2], 'OpenSSL/' + sys.argv[3]):
    check(part in pycurl.version, part)

server = HTTPServer(('127.0.0.1', 0), Handler)
thread = threading.Thread(target=server.serve_forever)
thread.daemon = True
thread.start()
base = 'http://127.0.0.1:%d' % server.server_port

# str and unicode option values (unicode goes through the patched encode call)
for wanted, url, opts in ((b'GET /a 1', base + '/a', {'HTTPHEADER': ['X-Test: 1']}),
                          (b'GET /b 2', u'%s/b' % base, {'HTTPHEADER': [u'X-Test: 2']}),
                          (b'POST x=1&y=2', base, {'POSTFIELDS': 'x=1&y=2'})):
    answer = request(url, **opts)
    check(answer == (200, wanted), answer)
code, data = request(base, HTTPPOST=[('field', 'value')])
check(code == 200 and b'name="field"' in data, data)
try:
    request(u'%s/\u00e4' % base)
    check(False, 'non-ASCII url accepted')
except UnicodeEncodeError:
    pass
request(base, COOKIEFILE='', COOKIEJAR='jar.txt')
with open('jar.txt') as jar:
    data = jar.read()
check('e2i' in data, data)
print('ok: local requests')

# HTTPS with the certificate check on, TLS 1.3 only
code, data = request('https://www.example.com/', SSL_VERIFYPEER=1, SSL_VERIFYHOST=2, SSLVERSION=pycurl.SSLVERSION_TLSv1_3,
                     CAINFO='/etc/ssl/certs/ca-certificates.crt')
check(code == 200 and b'Example Domain' in data, (code, data[:200]))
print('ok: https, TLS 1.3')

# requests in several threads at once, like the host search and the icon threads
results = []
threads = [threading.Thread(target=lambda: results.append(request('https://www.example.com/', SSL_VERIFYPEER=0, SSL_VERIFYHOST=0)[0])) for _ in range(4)]
for item in threads:
    item.start()
for item in threads:
    item.join()
check(results == [200] * 4, results)
print('ok: threads')
