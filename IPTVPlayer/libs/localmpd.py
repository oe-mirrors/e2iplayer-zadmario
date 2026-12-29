# -*- coding: utf-8 -*-
# A YouTube video with several audio languages for exteplayer3: a static DASH manifest of the video file and one
# audio file per language (each a whole file, read with HTTP ranges), served on 127.0.0.1 - exteplayer3 lists every
# audio AdaptationSet with its lang and switches between them, with -x it only gets one separate audio file. A local
# .mpd file does not work (FFmpeg's dash demuxer refuses file:// segments), http does. Python 2 and 3.
# localTextUrl(): the same for any text, e.g. a playlist a resolver puts together.
import hashlib
import re
import threading
from xml.sax.saxutils import escape, quoteattr

try:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from socketserver import ThreadingMixIn
except ImportError:  # Python 2
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer
    from SocketServer import ThreadingMixIn

from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc

MPD_NS = 'urn:mpeg:dash:schema:mpd:2011'
MAX_ENTRIES = 32

_lock = threading.Lock()
_server = None
_entries = {}
_order = []


class _ThreadingServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def log_message(self, *args):
        pass

    def do_GET(self):
        token = self.path.split('?', 1)[0].rsplit('/', 1)[-1].split('.', 1)[0]
        with _lock:
            body, mime = _entries.get(token, (None, ''))
        if body is None:
            self.send_error(404)
            return
        try:
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-cache')
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass  # the player closed the connection


def _startServer():
    global _server
    if _server is None:
        server = _ThreadingServer(('127.0.0.1', 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, name='E2iLocalMpd')
        thread.daemon = True
        thread.start()
        _server = server
        printDBG('localmpd: local MPD server on 127.0.0.1:%d' % server.server_address[1])
    return _server


def _toInt(value, default=0):
    try:
        return int(float(value))
    except Exception:
        return default


def _text(value):
    # utf-8 str on Python 2 (meta values may be unicode), str on Python 3
    if not isinstance(value, str):
        try:
            return value.encode('utf-8')
        except Exception:
            return str(value)
    return value


def _mimeCodecs(info):
    # 'video/mp4; codecs="avc1.640028"' -> ('video/mp4', 'avc1.640028')
    m = re.match(r'\s*([^;\s]+)\s*(?:;\s*codecs="([^"]*)")?', _text((info or {}).get('mime', '')))
    return (m.group(1), m.group(2) or '') if m else ('', '')


def multiAudioMpd(meta):
    # the manifest of a merge:// link of YouTubeParser (iptv_player_audios, iptv_dash_video / _audio / _duration);
    # '' when the meta does not describe such a video
    audios = [a for a in (meta.get('iptv_player_audios') or []) if isinstance(a, dict) and a.get('url')]
    videoMime, videoCodecs = _mimeCodecs(meta.get('iptv_dash_video'))
    audioMime, audioCodecs = _mimeCodecs(meta.get('iptv_dash_audio'))
    if len(audios) < 2 or not meta.get('video_url') or not videoMime.startswith('video/') or not audioMime.startswith('audio/'):
        return ''
    video = meta['iptv_dash_video']
    duration = _toInt(meta.get('iptv_dash_duration'))
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<MPD xmlns="%s" profiles="urn:mpeg:dash:profile:isoff-on-demand:2011" type="static" minBufferTime="PT2S"%s>'
             % (MPD_NS, ' mediaPresentationDuration="PT%dS"' % duration if duration > 0 else ''),
             ' <Period id="0" start="PT0S">',
             '  <AdaptationSet id="0" contentType="video" mimeType=%s>' % quoteattr(videoMime),
             '   <Representation id="v" codecs=%s bandwidth="%d" width="%d" height="%d">'
             % (quoteattr(videoCodecs), _toInt(video.get('bandwidth')), _toInt(video.get('width')), _toInt(video.get('height'))),
             '    <BaseURL>%s</BaseURL>' % escape(_text(meta['video_url'])),
             '   </Representation>',
             '  </AdaptationSet>']
    bandwidth = _toInt(meta['iptv_dash_audio'].get('bandwidth'))
    for idx, audio in enumerate(audios, 1):
        lines += ['  <AdaptationSet id="%d" contentType="audio" mimeType=%s lang=%s>' % (idx, quoteattr(audioMime), quoteattr(_text(audio.get('lang') or 'und'))),
                  '   <Label>%s</Label>' % escape(_text(audio.get('title', ''))),
                  '   <Representation id="a%d" codecs=%s bandwidth="%d">' % (idx, quoteattr(audioCodecs), bandwidth),
                  '    <BaseURL>%s</BaseURL>' % escape(_text(audio['url'])),
                  '   </Representation>',
                  '  </AdaptationSet>']
    lines += [' </Period>', '</MPD>', '']
    return '\n'.join(lines)


def localTextUrl(name, text, ext, mime):
    # http://127.0.0.1:<port>/mpd/<token>.<ext> serving a text (or bytes), None when the server cannot be started.
    # The same name again replaces the text
    body = text if isinstance(text, bytes) else text.encode('utf-8')
    token = hashlib.md5(name.encode('utf-8')).hexdigest()[:20]
    try:
        with _lock:
            if token in _order:
                _order.remove(token)
            _order.append(token)
            _entries[token] = (body, mime)
            while len(_order) > MAX_ENTRIES:
                _entries.pop(_order.pop(0), None)
            server = _startServer()
        return 'http://127.0.0.1:%d/mpd/%s.%s' % (server.server_address[1], token, ext)
    except Exception:
        printExc()
        return None


def localMultiAudioUrl(meta):
    # the address serving multiAudioMpd(meta), None when there is none or the server cannot be started
    text = multiAudioMpd(meta)
    if not text:
        return None
    url = localTextUrl(hashlib.md5(text if isinstance(text, bytes) else text.encode('utf-8')).hexdigest(), text, 'mpd', 'application/dash+xml')
    if url:
        printDBG('localmpd: %d audio languages %s -> %s' % (len(meta['iptv_player_audios']), [a.get('lang') for a in meta['iptv_player_audios']], url))
    return url
