# -*- coding: utf-8 -*-
#
#  IPTV downloader creator
#
#  $Id$
#
#
###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, IsExecutable
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import strwithmeta
from Plugins.Extensions.IPTVPlayer.libs.urlparser import urlparser
from Plugins.Extensions.IPTVPlayer.iptvdm.wgetdownloader import WgetDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.pwgetdownloader import PwgetDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.busyboxdownloader import BuxyboxWgetDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.m3u8downloader import M3U8Downloader
from Plugins.Extensions.IPTVPlayer.iptvdm.em3u8downloader import EM3U8Downloader
from Plugins.Extensions.IPTVPlayer.iptvdm.hlsdownloader import HLSDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.ehlsdownloader import EHLSDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.rtmpdownloader import RtmpDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.f4mdownloader import F4mDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.mergedownloader import MergeDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.ffmpegdownloader import FFMPEGDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.impersonatehlsdownloader import ImpersonateHLSDownloader  # add 071026
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdh import DMHelper
from Plugins.Extensions.IPTVPlayer.libs.pCommon import maskSecrets
from Plugins.Extensions.IPTVPlayer.p2p3.pVer import isPY2
if not isPY2():
    basestring = str  # the url check in DownloaderCreator() raised a NameError on Python 3
###################################################

###################################################
# FOREIGN import
###################################################
from Components.config import config
###################################################


def IsUrlDownloadable(url):
    if None != DownloaderCreator(url):
        return True
    else:
        return False

#29.05.26
def IsHlsLikeUrl(url):
    try:
        lowUrl = str(url).lower()
    except Exception:
        printExc()
        return False

    hlsMarkers = [
        '.m3u8',
        '/playlist/',
        'm3u8',
        'x-stream-inf'
    ]

    for marker in hlsMarkers:
        if marker in lowUrl:
            return True

    return False

###################################################
#29.05.26
###################################################
def DownloaderCreator(url, forDownload=False):
    printDBG("DownloaderCreator url[%r]" % maskSecrets(url))
    downloader = None
    downloaderParams = {}
    orgUrl = url

    try:
        url, downloaderParams = DMHelper.getDownloaderParamFromUrlWithMeta(url)
    except Exception:
        printExc()
        url = orgUrl
        downloaderParams = {}

    # Meta sicher holen
    urlMeta = {}
    try:
        urlMeta = getattr(orgUrl, 'meta', {})
        if not isinstance(urlMeta, dict):
            urlMeta = {}
    except Exception:
        printExc()
        urlMeta = {}

    # Fallback: einige Builds liefern alles schon in downloaderParams
    if not urlMeta and isinstance(downloaderParams, dict):
        urlMeta = downloaderParams

    proto = ''
    try:
        proto = urlMeta.get('iptv_proto', '')
    except Exception:
        printExc()
        proto = ''

    # Host-/Spezialfall für Downloader-Routing
    ffmpegCase = ''
    try:
        ffmpegCase = str(urlMeta.get('iptv_ffmpeg_case', ''))
    except Exception:
        printExc()
        ffmpegCase = ''

    # Fallback-Protokollerkennung aus URL
    if not proto:
        try:
            if isinstance(url, basestring):
                lowUrl = url.lower()
                if '.m3u8' in lowUrl:
                    proto = 'm3u8'
                elif lowUrl.startswith('merge://'):
                    proto = 'merge'
                elif lowUrl.startswith('mpd://') or '.mpd' in lowUrl:
                    proto = 'mpd'
                elif lowUrl.startswith('f4m://') or '.f4m' in lowUrl:
                    proto = 'f4m'
        except Exception:
            printExc()

    useFFmpeg = False
    try:
        useFFmpeg = bool(urlMeta.get('iptv_use_ffmpeg', False))
    except Exception:
        printExc()
        useFFmpeg = False

    printDBG("DownloaderCreator url[%s]" % maskSecrets(url))
    printDBG("DownloaderCreator iptv_proto[%s] iptv_use_ffmpeg[%s] iptv_ffmpeg_case[%s] forDownload[%s]" % (proto, useFFmpeg, ffmpegCase, forDownload))
    printDBG("DownloaderCreator downloaderParams[%s]" % maskSecrets(downloaderParams))

    #################################################
    # merge:// with HLS/DASH components (separate
    # audio+video renditions, e.g. Arte CMAF, Apple
    # bipbop) must be muxed with ffmpeg regardless of
    # caller. HLSDownloader's "-a" alt-audio path only
    # naively interleaves TS packets and yields an
    # unplayable file for fMP4, and MergeDownloader wgets
    # each component whole (fine for progressive URLs,
    # wrong for .m3u8/.mpd playlists).
    #################################################
    mergeNeedsFFmpeg = False
    try:
        if isinstance(url, basestring) and url.startswith('merge://'):
            compUrls = []
            try:
                for key in url.split('merge://', 1)[1].split('|'):
                    compUrls.append(str(urlMeta.get(key, key)))
            except Exception:
                printExc()
            mergeNeedsFFmpeg = any((IsHlsLikeUrl(u) or '.mpd' in u.lower()) for u in compUrls)
    except Exception:
        printExc()

    #################################################
    # Ein echter Download-Manager-Download eines YouTube
    # merge:// (progressiv, Audio+Video getrennt; erkennbar
    # am youtube_id-Meta-Key, den youtubeparser.py/
    # urlparser.py auf diesen URLs immer setzen) bevorzugt
    # MergeDownloader vor dem iptv_use_ffmpeg-Zwang unten:
    # nur der hat Sidecar- (.txt/.jpg) und MKV-Kapitel-
    # Unterstützung, sowie eine belastbarere
    # Vollständigkeitsprüfung für genau diesen Fall.
    # iptv_use_ffmpeg existiert auf diesen URLs nur, um die
    # gepufferte *Wiedergabe* zu beschleunigen (progressives
    # Muxen statt erst komplett herunterladen), und darf
    # einen echten Download nicht ebenfalls umleiten.
    # Bewusst auf youtube_id eingegrenzt (nicht merge://
    # allgemein), damit andere iptv_use_ffmpeg-merge://-Nutzer
    # (z.B. ARTEs getrennte CMAF/fMP4-Renditions, die ffmpeg
    # für Wiedergabe UND Download wirklich brauchen)
    # unberührt bleiben.
    #################################################
    if forDownload and proto == 'merge' and urlMeta.get('youtube_id') and not mergeNeedsFFmpeg:
        printDBG("DownloaderCreator: echter Download von YouTube merge:// -> MergeDownloader")
        try:
            return MergeDownloader()
        except Exception:
            printExc()

    #################################################
    # add 071026: HLS whose CDN answers 403 to every OpenSSL
    # client (hlsdl, ffmpeg, wget) - only curl-impersonate
    # gets the playlist and the segments. Set by
    # urlparserhelper.getImpersonateM3U8Playlist, for
    # buffered playback and real downloads alike.
    #################################################
    if urlMeta.get('iptv_impersonate_hls', False):
        printDBG("DownloaderCreator: iptv_impersonate_hls -> ImpersonateHLSDownloader")
        try:
            return ImpersonateHLSDownloader()
        except Exception:
            printExc()

    #################################################
    # WICHTIG:
    # Wenn iptv_use_ffmpeg=True gesetzt ist,
    # dann IMMER FFMPEGDownloader bevorzugen,
    # auch bei m3u8/HLS.
    #################################################
    if useFFmpeg:
        printDBG("DownloaderCreator: force FFMPEGDownloader by iptv_use_ffmpeg=True")
        try:
            downloader = FFMPEGDownloader()
        except Exception:
            printExc()
            downloader = None

        if downloader != None:
            return downloader

    #################################################
    # Host-/Spezialfälle, die gezielt über Meta
    # vom Parser markiert wurden
    #################################################
    if ffmpegCase == 'kinoger':
        printDBG("DownloaderCreator: force FFMPEGDownloader by iptv_ffmpeg_case=kinoger")
        try:
            downloader = FFMPEGDownloader()
        except Exception:
            printExc()
            downloader = None

        if downloader != None:
            return downloader

    if ffmpegCase == 'pornslash':
        printDBG("DownloaderCreator: force FFMPEGDownloader by iptv_ffmpeg_case=pornslash")
        try:
            downloader = FFMPEGDownloader()
        except Exception:
            printExc()
            downloader = None

        if downloader != None:
            return downloader

    if mergeNeedsFFmpeg:
        printDBG("DownloaderCreator: merge:// with HLS/DASH components -> FFMPEGDownloader")
        try:
            return FFMPEGDownloader()
        except Exception:
            printExc()

    #################################################
    # Standard-Zuordnung nach Protokoll
    #################################################
    try:
        if proto in ['m3u8', 'hls']:
            printDBG("DownloaderCreator: HLS/M3U8 -> HLSDownloader")
            downloader = HLSDownloader()

        elif proto in ['mpd', 'dash']:
            printDBG("DownloaderCreator: MPD/DASH -> FFMPEGDownloader")
            downloader = FFMPEGDownloader()

        elif proto in ['f4m']:
            printDBG("DownloaderCreator: F4M -> F4mDownloader")
            downloader = F4mDownloader()

        elif proto in ['merge']:
            printDBG("DownloaderCreator: MERGE -> MergeDownloader")
            downloader = MergeDownloader()

        elif proto in ['http', 'https', 'ftp', 'ftps']:
            if IsHlsLikeUrl(url):
                printDBG("DownloaderCreator: HTTP/HTTPS but HLS-like URL -> FFMPEGDownloader")
                downloader = FFMPEGDownloader()
            else:
                printDBG("DownloaderCreator: HTTP/HTTPS/FTP -> WgetDownloader")
                downloader = WgetDownloader()

        else:
            # Fallback nach URL-Endung
            lowUrl = ''
            try:
                lowUrl = url.lower()
            except Exception:
                printExc()
                lowUrl = ''

            if '.m3u8' in lowUrl:
                printDBG("DownloaderCreator: fallback .m3u8 -> HLSDownloader")
                downloader = HLSDownloader()
            elif '.f4m' in lowUrl:
                printDBG("DownloaderCreator: fallback .f4m -> F4mDownloader")
                downloader = F4mDownloader()
            elif '.mpd' in lowUrl:
                printDBG("DownloaderCreator: fallback .mpd -> FFMPEGDownloader")
                downloader = FFMPEGDownloader()
            elif IsHlsLikeUrl(lowUrl):
                printDBG("DownloaderCreator: fallback HLS-like URL -> FFMPEGDownloader")
                downloader = FFMPEGDownloader()
            else:
                printDBG("DownloaderCreator: fallback default -> WgetDownloader")
                downloader = WgetDownloader()

    except Exception:
        printExc()
        downloader = None

    return downloader

def UpdateDownloaderCreator(url):
    printDBG("UpdateDownloaderCreator url[%s]" % url)
    if url.startswith('https'):
        if IsExecutable(DMHelper.GET_WGET_PATH()):
            printDBG("UpdateDownloaderCreator WgetDownloader")
            return WgetDownloader()
        elif IsExecutable('python'):
            printDBG("UpdateDownloaderCreator PwgetDownloader")
            return PwgetDownloader()
    else:
        if IsExecutable('wget'):
            printDBG("UpdateDownloaderCreator BuxyboxWgetDownloader")
            return BuxyboxWgetDownloader()
        elif IsExecutable(DMHelper.GET_WGET_PATH()):
            printDBG("UpdateDownloaderCreator WgetDownloader")
            return WgetDownloader()
        elif IsExecutable('python'):
            printDBG("UpdateDownloaderCreator PwgetDownloader")
            return PwgetDownloader()
    printDBG("UpdateDownloaderCreator downloader not available")
    return PwgetDownloader()
