# -*- coding: utf-8 -*-
#
#  IPTV download helper
#
#  $Id$
#
#
###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import strwithmeta
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, GetPluginDir, GetFFmpegPath
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import enum
from Plugins.Extensions.IPTVPlayer.libs.pCommon import common, maskSecrets
from Plugins.Extensions.IPTVPlayer.p2p3.manipulateStrings import ensure_str
###################################################

###################################################
# FOREIGN import
###################################################
from Components.config import config
from Tools.Directories import fileExists
import os
import re
###################################################

# the tools of the package e2iplayer-deps (ffmpeg, wget, curl, rtmpdump come with the image)
DEPS_PACKAGE_TOOLS = ('hlsdl', 'f4mdump', 'cmdwrap', 'lsdir', 'e2ipow')


def MissingToolMessage(downloaderName, reason):
    """the message when a downloader cannot start: a missing tool is named with the package to install
    (the forum got "Downloader hlsdl m3u8 does not work properly. Status[/usr/bin/hlsdl: not found]")"""
    from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _
    reason = (reason or '').strip()
    tool = (downloaderName or '').split(' ')[0]
    if re.search(r'not found|no such file', reason, re.I):
        if tool.lower() in DEPS_PACKAGE_TOOLS:
            return _("%s is not installed. It comes with the package e2iplayer-deps - please install it from the feed.") % tool
        return _("%s is not installed on the receiver - please install it from the feed.") % tool
    return _("Downloading can not be started.\n Downloader %s does not work properly.\nStatus[%s]") % (downloaderName, reason)


class DMItemBase:
    def __init__(self, url, fileName):
        self.url = url

        self.fileName = fileName
        self.tmpFileName = ""

        self.fileSize = -1
        self.downloadedSize = 0
        self.downloadedProcent = -1
        self.downloadedSpeed = 0
        self.totalFileDuration = -1
        self.downloadedFileDuration = -1

        self.status = DMHelper.STS.WAITING
        self.tries = DMHelper.DOWNLOAD_TYPE.INITIAL
        # getName() of the downloader that ran the item ("hlsdl m3u8", "wget" ...)
        self.downloaderName = ""

        # instance of downloader
        self.downloader = None
        self.callback = None

    def __del__(self):
        printDBG("DMItemBase.__del__  ---------------------")


class DMHelper:
    STS = enum(WAITING='STS_WAITING',
                DOWNLOADING='STS_DOWNLOADING',
                DOWNLOADED='STS_DOWNLOADED',
                INTERRUPTED='STS_INTERRUPTED',
                ERROR='STS_ERROR',
                POSTPROCESSING='STS_POSTPROCESSING')
    DOWNLOAD_TYPE = enum(INITIAL='INIT_DOWNLOAD',
                          CONTINUE='CONTINUE_DOWNLOAD',
                          RETRY='RETRY_DOWNLOAD')

    HEADER_PARAMS = [{'marker': 'Host=', 'name': 'Host'},
                     {'marker': 'Accept=', 'name': 'Accept'},
                     {'marker': 'Cookie=', 'name': 'Cookie'},
                     {'marker': 'Referer=', 'name': 'Referer'},
                     {'marker': 'User-Agent=', 'name': 'User-Agent'},
                     {'marker': 'Range=', 'name': 'Range'},
                     {'marker': 'Orgin=', 'name': 'Orgin'},
                     {'marker': 'Origin=', 'name': 'Origin'},
                     {'marker': 'X-Playback-Session-Id=', 'name': 'X-Playback-Session-Id'},
                     {'marker': 'If-Modified-Since=', 'name': 'If-Modified-Since'},
                     {'marker': 'If-None-Match=', 'name': 'If-None-Match'},
                     {'marker': 'X-Forwarded-For=', 'name': 'X-Forwarded-For'},
                     {'marker': 'Authorization=', 'name': 'Authorization'},
                     ]

    HANDLED_HTTP_HEADER_PARAMS = ['Host', 'Accept', 'Cookie', 'Referer', 'User-Agent', 'Range', 'Orgin', 'Origin', 'X-Playback-Session-Id', 'If-Modified-Since', 'If-None-Match', 'X-Forwarded-For', 'Authorization', 'Accept-Language']
    IPTV_DOWNLOADER_PARAMS = ['iptv_wget_continue', 'iptv_wget_timeout', 'iptv_wget_waitretry', 'iptv_wget_retry_on_http_error', 'iptv_wget_tries']

    @staticmethod
    def GET_PWGET_PATH():
        return GetPluginDir('iptvdm/pwget.py')

    @staticmethod
    def GET_WGET_PATH():
        return config.plugins.iptvplayer.wgetpath.value

    @staticmethod
    def GET_F4M_PATH():
        return config.plugins.iptvplayer.f4mdumppath.value

    @staticmethod
    def GET_HLSDL_PATH():
        return config.plugins.iptvplayer.hlsdlpath.value

    # hlsdl -R keeps "<output>.hlsdl.resume" next to the output while a VOD download runs,
    # so an interrupted run can be continued instead of started over
    HLSDL_RESUME_SUFFIX = '.hlsdl.resume'
    _hlsdlResumeSupported = None
    _hlsdlHelpText = None

    @staticmethod
    def hlsdlVersionInHelp(helpText):
        # (major, minor) from the "hlsdl vX.Y" line of the usage text, (0, 0) when missing
        match = re.search(r'hlsdl v(\d+)\.(\d+)', helpText or '')
        return (int(match.group(1)), int(match.group(2))) if match else (0, 0)

    @staticmethod
    def hlsdlHelpText():
        # Probed once per run: hlsdl without arguments only prints its usage text and exits. Nothing is
        # remembered while hlsdl is missing (the path is set by the setup, hlsdl may be installed later).
        if not DMHelper._hlsdlHelpText:
            text = ''
            try:
                path = DMHelper.GET_HLSDL_PATH()
                if os.path.isfile(path):
                    pipe = os.popen("'%s' 2>&1 </dev/null" % path.replace("'", "'\\''"))
                    try:
                        text = pipe.read()
                    finally:
                        pipe.close()
            except Exception:
                printExc()
            DMHelper._hlsdlHelpText = text or None
        return DMHelper._hlsdlHelpText or ''

    @staticmethod
    def hlsdlResumeInHelp(helpText):
        # the usage text of an hlsdl that can resume: version 0.31+ (the sidecar format the
        # plugin relies on) and the -R option listed
        try:
            text = helpText or ''
            if DMHelper.hlsdlVersionInHelp(text) < (0, 31):
                return False
            return re.search(r'^-R \.\.\. ', text, re.MULTILINE) is not None
        except Exception:
            printExc()
            return False

    @staticmethod
    def hlsdlSupportsResume():
        # A build without -R must never be handed the option (it aborts with the usage text),
        # so any doubt means "not supported" and the old behaviour (start over) stays. Nothing is
        # remembered while hlsdl is missing (it may be installed later)
        if DMHelper._hlsdlResumeSupported is None:
            helpText = DMHelper.hlsdlHelpText()
            if not helpText:
                return False
            DMHelper._hlsdlResumeSupported = DMHelper.hlsdlResumeInHelp(helpText)
            printDBG("DMHelper.hlsdlSupportsResume [%r]" % DMHelper._hlsdlResumeSupported)
        return DMHelper._hlsdlResumeSupported

    @staticmethod
    def _hlsdlResumeFiles(filePath):
        from Plugins.Extensions.IPTVPlayer.iptvdm.downloaderhelpers import fsPath
        sidecar = fsPath(filePath) + DMHelper.HLSDL_RESUME_SUFFIX
        return [sidecar, sidecar + '.tmp']

    @staticmethod
    def hasHlsdlResumeFile(filePath):
        try:
            return bool(filePath) and os.path.isfile(DMHelper._hlsdlResumeFiles(filePath)[0])
        except Exception:
            printExc()
            return False

    @staticmethod
    def hasResumeFiles(filePath):
        # what a download leaves to be continued: hlsdl's resume sidecar
        return DMHelper.hasHlsdlResumeFile(filePath)

    @staticmethod
    def removeHlsdlResumeFiles(filePath):
        try:
            if filePath:
                for path in DMHelper._hlsdlResumeFiles(filePath):
                    if os.path.isfile(path):
                        os.remove(path)
        except Exception:
            printExc()

    @staticmethod
    def hlsdlCutsImageHeads():
        # hlsdl 0.34+ cuts an image head (PNG/JPEG/GIF/WEBP) off disguised MPEG-TS segments itself
        return DMHelper.hlsdlVersionInHelp(DMHelper.hlsdlHelpText()) >= (0, 34)

    @staticmethod
    def hlsdlDecodesPixelPng():
        # hlsdl 0.41+ decodes PNG segments with the MPEG-TS in their pixels ("KWP1" header / "kwLn" chunk) itself
        return DMHelper.hlsdlVersionInHelp(DMHelper.hlsdlHelpText()) >= (0, 41)

    @staticmethod
    def GET_FFMPEG_PATH():
        return GetFFmpegPath()

    @staticmethod
    def GET_RTMPDUMP_PATH():
        return config.plugins.iptvplayer.rtmpdumppath.value

    # the containers a video download may end up in (the FFmpeg/HLS downloaders rename e.g. .mp4 -> .ts afterwards)
    VIDEO_FILE_EXTS = ('.mp4', '.mkv', '.ts', '.webm', '.mov', '.flv', '.avi', '.m4v')

    @staticmethod
    def nameKey(fileName):
        # two paths with the same key are one download name: "Name.mp4" becomes "Name.ts" or "Name.mkv" when it is done
        fileName = ensure_str(fileName or '').replace('\\', '/').replace('//', '/')
        stem, ext = os.path.splitext(fileName)
        return (stem if ext.lower() in DMHelper.VIDEO_FILE_EXTS else fileName).lower()

    @staticmethod
    def makeUnikalFileName(fileName, withTmpFileName=True, addDateToFileName=False, videoSiblings=False, taken=()):
        # videoSiblings: a name counts as taken when the same name exists with any video extension - the downloader
        # may still rename the file to its real container, "Name 2.mp4" must not become "Name 2 2.ts" then
        # taken: names (nameKey) of other downloads whose file is not on the disk yet
        # if this function is called
        # no more than once per second
        # date and time (with second)
        # is sufficient to provide a unique name
        from time import gmtime, strftime
        date = strftime("%Y-%m-%d_%H:%M:%S_", gmtime())

        if not addDateToFileName:
            # the number goes before the extension ("Name 2.mp4"), so the copies sort next to the first file
            # (it was a prefix: "2. Name.mp4")
            name, ext = os.path.splitext(os.path.basename(fileName))
            tries = 10
            for idx in range(tries):
                if idx > 0:
                    uniqueID = ' ' + str(idx + 1)
                else:
                    uniqueID = ''
                newFileName = os.path.dirname(fileName) + os.sep + name + uniqueID + ext
                if fileExists(newFileName) or DMHelper.nameKey(newFileName) in taken:
                    continue
                if videoSiblings and ext.lower() in DMHelper.VIDEO_FILE_EXTS:
                    stem = os.path.dirname(fileName) + os.sep + name + uniqueID
                    if any(fileExists(stem + other) or fileExists(stem + other.upper()) for other in DMHelper.VIDEO_FILE_EXTS):
                        continue
                if withTmpFileName:
                    tmpFileName = os.path.dirname(fileName) + os.sep + "." + name + uniqueID + ext
                    if fileExists(tmpFileName):
                        continue
                    return newFileName, tmpFileName
                else:
                    return newFileName

        newFileName = os.path.dirname(fileName) + os.sep + date.replace(':', '.') + os.path.basename(fileName)
        if withTmpFileName:
            tmpFileName = os.path.dirname(fileName) + os.sep + "." + date.replace(':', '.') + os.path.basename(fileName)
            return newFileName, tmpFileName
        else:
            return newFileName

    @staticmethod
    def getProgressFromF4fSTSFile(file):
        ret = 0
        try:
            fo = open(file, "r")
            lines = fo.readlines()
            fo.close()
        except Exception:
            return ret
        if 0 < len(lines):
            match = re.search("|PROGRESS|([0-9]+?)/([0-9]+?)|", lines[1])
            if match:
                ret = 100 * int(match.group(1)) / int(match.group(2))
        return ret

    @staticmethod
    def getFileSize(filename):
        try:
            st = os.stat(filename)
            ret = st.st_size
        except Exception:
            ret = -1
        return ret

    @staticmethod
    def getRemoteContentInfoByUrllib(url, addParams={}):
        remoteContentInfo = {}
        addParams = DMHelper.downloaderParams2UrllibParams(addParams)
        addParams['max_data_size'] = 0

        cm = common()
        # only request
        sts = cm.getPage(url, addParams)[0]
        if sts:
            remoteContentInfo = {'Content-Length': cm.meta.get('content-length', -1), 'Content-Type': cm.meta.get('content-type', '')}
        printDBG("getRemoteContentInfoByUrllib: [%r]" % remoteContentInfo)
        return sts, remoteContentInfo

    @staticmethod
    def downloaderParams2UrllibParams(params):
        tmpParams = {}
        userAgent = params.get('User-Agent', '')
        if '' != userAgent:
            tmpParams['User-Agent'] = userAgent
        cookie = params.get('Cookie', '')
        if '' != cookie:
            tmpParams['Cookie'] = cookie

        if len(tmpParams) > 0:
            return {'header': tmpParams}
        else:
            return {}

    @staticmethod
    def getDownloaderParamFromUrlWithMeta(url, httpHeadersOnly=False):
        # DownloaderCreator also gets plain str urls (article covers, picture player)
        meta = getattr(url, 'meta', None) or {}
        printDBG("DMHelper.getDownloaderParamFromUrlWithMeta url[%s], url.meta[%r]" % (maskSecrets(url), maskSecrets(meta)))
        downloaderParams = {}
        for key in meta:
            if key in DMHelper.HANDLED_HTTP_HEADER_PARAMS:
                downloaderParams[key] = meta[key]
            elif key == 'http_proxy':
                downloaderParams[key] = meta[key]
        if not httpHeadersOnly:
            for key in DMHelper.IPTV_DOWNLOADER_PARAMS:
                if key in meta:
                    downloaderParams[key] = meta[key]
        return url, downloaderParams

    @staticmethod
    def getDownloaderParamFromUrl(url):
        if isinstance(url, strwithmeta):
            return DMHelper.getDownloaderParamFromUrlWithMeta(url)

        downloaderParams = {}
        paramsTab = url.split('|')
        url = paramsTab[0]
        del paramsTab[0]

        for param in DMHelper.HEADER_PARAMS:
            for item in paramsTab:
                if item.startswith(param['marker']):
                    downloaderParams[param['name']] = item[len(param['marker']):]

        # ugly workaround the User-Agent param should be passed in url
        if -1 < url.find('apple.com'):
            downloaderParams['User-Agent'] = 'QuickTime/7.6.2'

        return url, downloaderParams

    @staticmethod
    def getBaseWgetCmd(downloaderParams={}):
        printDBG("getBaseWgetCmd downloaderParams[%r]" % maskSecrets(downloaderParams))
        from Plugins.Extensions.IPTVPlayer.iptvdm.downloaderhelpers import shellQuote
        headerOptions = ''
        proxyOptions = ''

        #defaultHeader = ' --header "User-Agent: Mozilla/5.0 (X11; Ubuntu; Linux i686; rv:21.0) Gecko/20100101 Firefox/21.0" '
        defaultHeader = ' --header "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/73.0.3683.103 Safari/537.36" '
        for key, value in list(downloaderParams.items()):
            if value != '':
                if key in DMHelper.HANDLED_HTTP_HEADER_PARAMS:
                    if 'Cookie' == key:
                        headerOptions += ' --cookies=off '
                    # values (cookies, referer, ...) partly come from web servers - always escaped
                    headerOptions += ' --header "%s: %s" ' % (key, shellQuote(value))
                    if key == 'User-Agent':
                        defaultHeader = ''
                elif key == 'http_proxy':
                    proxyOptions += ' -e use_proxy=yes -e http_proxy="%s" -e https_proxy="%s" ' % (shellQuote(value), shellQuote(value))

        wgetContinue = ''
        if downloaderParams.get('iptv_wget_continue', False):
            wgetContinue = ' -c --timeout="%s" --waitretry="%s" ' % (shellQuote(downloaderParams.get('iptv_wget_timeout', 30)), shellQuote(downloaderParams.get('iptv_wget_waitretry', 1)))
        else:
            if 'iptv_wget_timeout' in downloaderParams:
               wgetContinue += ' --timeout="%s" ' % shellQuote(downloaderParams['iptv_wget_timeout'])
            if 'iptv_wget_waitretry' in downloaderParams:
               wgetContinue += ' --waitretry="%s" ' % shellQuote(downloaderParams['iptv_wget_waitretry'])
            if 'iptv_wget_retry_on_http_error' in downloaderParams:
               wgetContinue += ' --retry-on-http-error="%s" ' % shellQuote(downloaderParams['iptv_wget_retry_on_http_error'])
            if 'iptv_wget_tries' in downloaderParams:
               wgetContinue += ' --tries="%s" ' % shellQuote(downloaderParams['iptv_wget_tries'])

        if 'start_pos' in downloaderParams:
            wgetContinue = ' --start-pos="%s" ' % shellQuote(downloaderParams['start_pos'])

        cmd = DMHelper.GET_WGET_PATH() + wgetContinue + defaultHeader + ' --no-check-certificate ' + headerOptions + proxyOptions
        printDBG("getBaseWgetCmd return cmd[%s]" % maskSecrets(cmd))
        return cmd

    @staticmethod
    def getBaseHLSDLCmd(downloaderParams={}):
        from Plugins.Extensions.IPTVPlayer.iptvdm.downloaderhelpers import shellQuote
        printDBG("getBaseHLSDLCmd downloaderParams[%r]" % maskSecrets(downloaderParams))
        headerOptions = ''
        proxyOptions = ''

        #userAgent = ' -u "Mozilla/5.0 (X11; Ubuntu; Linux i686; rv:21.0) Gecko/20100101 Firefox/21.0" '
        userAgent = ' -u "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/73.0.3683.103 Safari/537.36" '
        for key, value in list(downloaderParams.items()):
            if value != '':
                if key in DMHelper.HANDLED_HTTP_HEADER_PARAMS:
                    if key == 'User-Agent':
                        userAgent = ' -u "%s" ' % shellQuote(value)
                    else:
                        headerOptions += ' -h "%s: %s" ' % (key, shellQuote(value))
                elif key == 'http_proxy':
                    # hlsdl takes the proxy with -p; the wget "-e use_proxy=..." form it used to get
                    # set the live playlist refresh delay to 0 (-e) and never used the proxy
                    proxyOptions += ' -p "%s" ' % shellQuote(value)

        cmd = DMHelper.GET_HLSDL_PATH() + ' -q -f -b ' + userAgent + headerOptions + proxyOptions
        printDBG("getBaseHLSDLCmd return cmd[%s]" % maskSecrets(cmd))
        return cmd
