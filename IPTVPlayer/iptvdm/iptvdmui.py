# -*- coding: utf-8 -*-
# Last Modified: 2026-12-07 LCD cover of a download with an umlaut in its name (Python 2)
# Updated to resolve renamed video files (.mp4 -> .mkv and similar) for play/remove actions,
# extend archive video detection, ignore non-subtitle sidecar text files,
# and delete related sidecar files with immediate list refresh on remove. - Kamikaze24
#
#  IPTV download manager UI
#
#  $Id$
#
#
###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, eConnectCallback, GetIconDir, GetLsdirPath, E2PrioFix, formatBytes
from Plugins.Extensions.IPTVPlayer.components.iptvplayer import IPTVStandardMoviePlayer, IPTVMiniMoviePlayer
from Plugins.Extensions.IPTVPlayer.components.iptvextmovieplayer import IPTVExtMoviePlayer
from Plugins.Extensions.IPTVPlayer.components.iptvlcd import addLcdSources, colorSummaryIfWanted, lcdSetTitle
from Plugins.Extensions.IPTVPlayer.components.iconmenager import FindCachedIcon
from Plugins.Extensions.IPTVPlayer.components.iptvconfigmenu import ConfigMenu, GetMoviePlayer
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _

from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdh import DMHelper, DMItemBase
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvlist import IPTVDownloadManagerList
from Plugins.Extensions.IPTVPlayer.iptvdm.downloaderhelpers import isTempDownloadName, removeDownloadFiles, shellQuote
###################################################
from Plugins.Extensions.IPTVPlayer.p2p3.manipulateStrings import ensure_str
from Plugins.Extensions.IPTVPlayer.components import minitv
###################################################
# FOREIGN import
###################################################
from Screens.Screen import Screen
from Screens.ChoiceBox import ChoiceBox
from Tools.BoundFunction import boundFunction
from enigma import getDesktop, eTimer, eConsoleAppContainer
from Components.config import config
from Components.ActionMap import ActionMap, HelpableActionMap
from Components.Label import Label
from Components.Sources.StaticText import StaticText
from Components.config import config

from os import chmod as os_chmod, path as os_path
from glob import glob
###################################################

#########################################################
#                    GLOBALS
#########################################################
gIPTVDM_listChanged = False


class IPTVDMWidget(Screen):

    # also the audio downloads: .mp3 (the download manager's default for audio items), .aac (radio HLS)
    VIDEO_FILE_EXTENSIONS = ('.flv', '.mp4', '.mkv', '.avi', '.mov', '.ts', '.m2ts', '.wmv', '.mpeg', '.mpg', '.m4v', '.webm', '.mp3', '.aac')

    sz_w = getDesktop(0).size().width() - 190
    sz_h = getDesktop(0).size().height() - 195
    if sz_h < 500:
        sz_h += 4
    skin = """
        <screen name="IPTVDMWidget" position="center,center" title="%s" size="%d,%d" backgroundColor="#34111112">
         <ePixmap position="5,9"   zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="180,9" zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="385,9" zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="590,9" zPosition="4" size="35,30" pixmap="%s" transparent="1" alphatest="on" />
         <widget render="Label" source="key_red"    position="45,9"  size="140,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_green"  position="225,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_yellow" position="425,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_blue"   position="635,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget name="list" position="5,100" zPosition="2" size="%d,%d" scrollbarMode="showOnDemand" transparent="0"  backgroundColor="#00000000" enableWrapAround="1" />
         <widget name="titel" position="5,47" zPosition="1" size="%d,23" font="Regular;20" transparent="1"  backgroundColor="#00000000"/>
        </screen>""" % (_("%s download manager") % "E2iPlayer",
            sz_w, sz_h, # size
            GetIconDir('red.png'), GetIconDir('green.png'), GetIconDir('yellow.png'), GetIconDir('blue.png'),
            sz_w - 10, sz_h - 20, # size list
            sz_w - 135, # size titel
            )
        # <widget render="Label" source="key_yellow" position="220,9" size="180,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
        # <widget render="Label" source="key_blue" position="630,9" size="140,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />

    @staticmethod
    def _miniTvSkin(layout):
        # MiniTV: a big zad window (image window frame and title bar) - the colour keys stay on top,
        # the TV picture under them on the right, the list ends left of it (components/minitv.py)
        px = minitv.px
        right, height = layout['contentRight'], layout['height']
        return """
        <screen name="IPTVDMWidget" position="%s" title="%s" size="%d,%d" backgroundColor="#34111112" flags="wfNoBorder">
         %s
         <ePixmap position="5,9"   zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="180,9" zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="385,9" zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />
         <ePixmap position="590,9" zPosition="4" size="35,30" pixmap="%s" transparent="1" alphatest="on" />
         <widget render="Label" source="key_red"    position="45,9"  size="140,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_green"  position="225,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_yellow" position="425,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget render="Label" source="key_blue"   position="635,9" size="300,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />
         <widget name="list" position="5,100" zPosition="2" size="%d,%d" scrollbarMode="showOnDemand" transparent="0"  backgroundColor="#00000000" enableWrapAround="1" />
         <widget name="titel" position="5,47" zPosition="1" size="%d,23" font="Regular;20" transparent="1"  backgroundColor="#00000000"/>
        </screen>""" % (
            layout['position'], _("%s download manager") % "E2iPlayer", layout['width'], height,
            layout['xml'],
            GetIconDir('red.png'), GetIconDir('green.png'), GetIconDir('yellow.png'), GetIconDir('blue.png'),
            right - 5, height - 100 - px(10),
            right - 10,
        )

    def __init__(self, session, downloadmanager):
        self.session = session
        miniTvLayout = minitv.layout(top=47)  # under the colour keys (fixed pixels, y 9..36)
        if miniTvLayout:
            self.skin = self._miniTvSkin(miniTvLayout)
        Screen.__init__(self, session)

        self.currentService = self.session.nav.getCurrentlyPlayingServiceReference()
        self.session.nav.event.append(self.__event)

        self["key_red"] = StaticText(_("Stop"))
        self["key_green"] = StaticText(_("Start"))
        self["key_yellow"] = StaticText(_("Archive"))
        self["key_blue"] = StaticText(_("Downloads"))

        self["list"] = IPTVDownloadManagerList()
        self["list"].connectSelChanged(self.onSelectionChanged)
        self["actions"] = ActionMap(["WizardActions", "DirectionActions", "ColorActions"],
        {
            "ok": self.ok_pressed,
            "back": self.back_pressed,
            "red": self.red_pressed,
            "green": self.green_pressed,
            "yellow": self.yellow_pressed,
            "blue": self.blue_pressed,

        }, -1)

        self["titel"] = Label()
        # the colour LCD, same screen as the player: position in the list | percent | speed, size or state, see updateLcd()
        addLcdSources(self, _("E2iPlayer downloader"))
        self.lcdLastState = None
        self.lcdCoverKey = None

        self.DM = downloadmanager
        self.DM.connectListChanged(self.onListChanged)
        self.DM.setUpdateProgress(True)
        self.setManagerStatus()

        self.started = 0
        global gIPTVDM_listChanged
        gIPTVDM_listChanged = True

        self.onClose.append(self.__onClose)
        self.onShow.append(self.onStart)

        #main Timer to refresh liar
        self.mainTimer = eTimer()
        self.mainTimer_conn = eConnectCallback(self.mainTimer.timeout, self.reloadList)
        # every 500ms Proxy Queue will be checked
        self.mainTimer.start(500)

        self.localMode = False
        self.localFiles = []
        self.tmpSeen = set()
        self.tmpDMPaths = {}
        self.console = eConsoleAppContainer()
        self.console_appClosed_conn = eConnectCallback(self.console.appClosed, self.refreshFinished)
        self.console_stderrAvail_conn = eConnectCallback(self.console.stderrAvail, self.refreshNewData)
        self.underRefreshing = False

        self.iptvclosing = False
        self.currList = []

    #end def __init__(self, session):

    def refreshFinished(self, code):
        printDBG("IPTVDMWidget.refreshFinished")
        if self.iptvclosing:
            return
        self.localFiles = []
        self.tmpList.sort(key=lambda x: x.fileName.lower())
        self.localFiles = self.tmpList
        self.tmpList = []
        self.tmpData = ''
        self.tmpSeen = set()
        self.underRefreshing = False
        self.reloadList(True)

    def refreshNewData(self, data):
        printDBG("IPTVDMWidget.refreshNewData")
        if self.iptvclosing:
            return
        self.tmpData += ensure_str(data)
        newFiles = self.tmpData.split('\n')
        if not self.tmpData.endswith('\n'):
            self.tmpData = newFiles[-1]
            del newFiles[-1]
        else:
            self.tmpData = ''

        # existing paths of the DM items, resolved once per scan (the stat/glob of _getExistingFilePath() used to
        # run per file x DM item); rebuilt per chunk since currList may change mid-scan
        dmPaths = set()
        for item2 in self.currList:
            try:
                dmPaths.add(self.tmpDMPaths[item2.fileName])
            except KeyError:
                item2FileName = self._getExistingFilePath(item2.fileName)
                self.tmpDMPaths[item2.fileName] = item2FileName
                dmPaths.add(item2FileName)

        for item in newFiles:
            params = item.split('//')
            if 4 > len(params):
                continue
            if item.startswith('.'):
                continue # do not list hidden items

            fileName = self._getArchiveFilePath(params[0])
            if not fileName:
                continue

            if fileName in dmPaths:
                continue
            # never list the same file twice in one scan
            if fileName in self.tmpSeen:
                continue
            self.tmpSeen.add(fileName)

            listItem = DMItemBase(url=fileName, fileName=fileName)
            try:
                listItem.downloadedSize = os_path.getsize(fileName)
            except Exception:
                listItem.downloadedSize = 0
            listItem.status = DMHelper.STS.DOWNLOADED
            listItem.downloadIdx = -1
            self.tmpList.append(listItem)

    def _getArchiveFilePath(self, fileName):
        # only real video files become Archive entries: a sidecar (x.jpg, x.txt, x.srt next to every download)
        # used to be mapped onto the video with its base name, a second / third "x.mkv" row - lsdir lists the
        # video itself anyway (1:1 python3)
        fileName = ensure_str(fileName).strip()
        if fileName.startswith('.') or isTempDownloadName(fileName):
            return None

        fullPath = os_path.join(config.plugins.iptvplayer.NaszaSciezka.value, fileName)
        if self._isVideoFile(fullPath):
            return fullPath
        return None

    def _isVideoFile(self, fileName):
        return os_path.isfile(fileName) and os_path.splitext(fileName)[1].lower() in self.VIDEO_FILE_EXTENSIONS

    def _getPossibleVideoFiles(self, baseName):
        candidates = []
        for ext in self.VIDEO_FILE_EXTENSIONS:
            candidates.append(baseName + ext)
        return candidates

    def _getExistingFilePath(self, fileName):
        fileName = ensure_str(fileName).replace('//', '/')
        if self._isVideoFile(fileName):
            return fileName

        baseName, ext = os_path.splitext(fileName)
        if ext.lower() in self.VIDEO_FILE_EXTENSIONS:
            for candidate in self._getPossibleVideoFiles(baseName):
                if os_path.exists(candidate):
                    printDBG("IPTVDMWidget._getExistingFilePath substitute [%s] -> [%s]" % (fileName, candidate))
                    return candidate

        try:
            matches = glob(baseName + '.*')
            for candidate in matches:
                if self._isVideoFile(candidate):
                    printDBG("IPTVDMWidget._getExistingFilePath glob substitute [%s] -> [%s]" % (fileName, candidate))
                    return candidate
        except Exception:
            printExc()
        return fileName

    def leaveMoviePlayer(self, answer=None, position=None, *args, **kwargs):
        self.DM.setUpdateProgress(True)
        self.session.nav.playService(self.currentService)
        return

    def setManagerStatus(self):
        status = _("Manager status: ")
        if self.DM.isRunning():
            self["titel"].setText(status + _("STARTED"))
        else:
            self["titel"].setText(status + _("STOPPED"))

    def onListChanged(self):
        global gIPTVDM_listChanged
        gIPTVDM_listChanged = True
        return

    def __del__(self):
        printDBG("IPTVDMWidget.__del__ ---------------------------------------")

    def __onClose(self):
        # unsubscribe callback functions and break cycles references
        self.iptvclosing = True
        if None != self.console:
            self.console_appClosed_conn = None
            self.console_stderrAvail_conn = None
            self.console_stdoutAvail_conn = None
            self.console.sendCtrlC()
            self.console = None
        self.DM.disconnectListChanged(self.onListChanged)
        self.DM.setUpdateProgress(False)
        self.DM = None
        try:
            self.mainTimer_conn = None
            self.mainTimer.stop()
            self.mainTimer = None
        except Exception:
            printExc()
        try:
            self.currentService = None
            self.session.nav.event.remove(self.__event)
            self["list"].disconnectSelChanged(self.onSelectionChanged)

            self.onClose.remove(self.__onClose)
            self.onShow.remove(self.onStart)
        except Exception:
            printExc()

    def red_pressed(self):
        self.DM.stopWorkThread()
        self.setManagerStatus()
        return

    def green_pressed(self):
        self.DM.runWorkThread()
        self.setManagerStatus()
        return

    def yellow_pressed(self):
        if self.iptvclosing:
            return
        if not self.underRefreshing:
            self.underRefreshing = True
            self.tmpList = []
            self.tmpData = ''
            self.tmpSeen = set()
            self.tmpDMPaths = {}
            lsdirPath = GetLsdirPath()
            try:
                os_chmod(lsdirPath, 0o777)
            except Exception:
                printExc()
            cmd = '%s "%s" rl r' % (lsdirPath, shellQuote(config.plugins.iptvplayer.NaszaSciezka.value))
            printDBG("cmd[%s]" % cmd)
            self.console.execute(E2PrioFix(cmd))

        self.localMode = True
        self.reloadList(True)
        return

    def blue_pressed(self):
        if self.iptvclosing:
            return
        self.localMode = False
        self.reloadList(True)
        return

    def onSelectionChanged(self):
        return

    def back_pressed(self):
        if self.console:
            self.console.sendCtrlC()
        self.close()
        return

    def ok_pressed(self):
        if self.iptvclosing:
            return

        item = self.getSelItem()
        if item is not None:
            self.session.openWithCallback(boundFunction(self.makeActionOnDownloadItem, self._itemKey(item)), ChoiceBox, title=_("Select action"), list=self._itemActionOptions(item))

    def _itemActionOptions(self, item):
        # wszystkie dostepne opcje
        play = []
        play.append((_('Play with [%s] player') % GetMoviePlayer(True, False).getText(), 'play', GetMoviePlayer(True, False).value))
        play.append((_('Play with [%s] player') % GetMoviePlayer(True, True).getText(), 'play', GetMoviePlayer(True, True).value))

        cont = ((_('Continue downloading'), 'continue'),)
        retry = ((_('Download again'), 'retry'),)
        stop = ((_('Stop downloading'), 'stop'),)
        remove = ((_('Remove file'), 'remove'),)
        delet = ((_('Remove item'), 'delet'),)
        move = ((_('Promote item'), 'move'),)

        options = []
        if item != None:
            ownsFile = self.localMode or self.DM.ownsFile(item)
            if self.localMode:
                options.extend(play)
                options.extend(remove)
            elif DMHelper.STS.DOWNLOADED == item.status:
                options.extend(play)
                options.extend(remove if ownsFile else delet)
                options.extend(retry)
            elif DMHelper.STS.INTERRUPTED == item.status:
                if ownsFile:
                    options.extend(play)
                # hlsdl can continue when the interrupted run left its resume sidecar and the installed
                # hlsdl knows -R. The other downloaders start over.
                if ownsFile and self._canContinueHlsdl(item):
                    options.extend(cont)
                options.extend(retry)
                options.extend(remove if ownsFile else delet)
            elif DMHelper.STS.DOWNLOADING == item.status:
                options.extend(play)
                options.extend(stop)
            elif DMHelper.STS.WAITING == item.status:
                options.extend(move)
                options.extend(delet)
            elif DMHelper.STS.ERROR == item.status:
                options.extend(retry)
                options.extend(remove if ownsFile else delet)
        return options

    def _canContinueHlsdl(self, item):
        # an interrupted hlsdl download can be continued when its run left the resume sidecar and
        # the installed hlsdl still supports -R (otherwise "Download again" is the only way)
        try:
            return getattr(item, 'downloaderName', '') == 'hlsdl m3u8' and DMHelper.hlsdlSupportsResume() and DMHelper.hasHlsdlResumeFile(item.fileName)
        except Exception:
            printExc()
            return False

    def _itemKey(self, item):
        # what names a row while a popup is open: the list goes on changing behind it (Archive rows have no
        # downloadIdx, there it is the file)
        return ('file', item.fileName) if self.localMode else ('idx', item.downloadIdx)

    def _findItem(self, itemKey):
        # the item of _itemKey() as it is now, None when it is gone
        kind, value = itemKey
        if kind == 'idx':
            return self.DM.getItem(value)
        for item in self.localFiles:
            if item.fileName == value:
                return item
        return None

    def makeActionOnDownloadItem(self, itemKey, ret=None):
        if self.iptvclosing or ret is None:
            return
        item = self._findItem(itemKey)
        if item is None or not any(opt[1] == ret[1] for opt in self._itemActionOptions(item)):
            # it ended, started or was removed while the popup was open
            printDBG("makeActionOnDownloadItem: the row has changed meanwhile, nothing done")
            self.reloadList(True)
            return
        if None != item:
            playFileName = self._getExistingFilePath(item.fileName) if ret[1] == "play" else item.fileName
            printDBG("makeActionOnDownloadItem " + ret[1] + (" for downloadIdx[%d]" % item.downloadIdx))
            if playFileName != item.fileName:
                printDBG("makeActionOnDownloadItem substitute fileName [%s] -> [%s]" % (item.fileName, playFileName))
            if ret[1] == "play":
                title = playFileName
                try:
                    title = os_path.basename(title)
                    title = os_path.splitext(title)[0]
                except Exception:
                    printExc()
                # when we watch we no need update sts
                self.DM.setUpdateProgress(False)
                player = ret[2]
                if "mini" == player:
                    self.session.openWithCallback(self.leaveMoviePlayer, IPTVMiniMoviePlayer, playFileName, title)
                elif player in ["exteplayer", "extgstplayer"]:
                    additionalParams = {}
                    # the film's sidecar .jpg for the LCD, the info panel and the audio screensaver of the player
                    cover = self._lcdCoverPath(item, playFileName)
                    if cover:
                        additionalParams['cover_path'] = cover
                    if playFileName.split('.')[-1] in ['mp3', 'm4a', 'ogg', 'wma', 'fla', 'wav', 'flac']:
                        additionalParams['show_iframe'] = config.plugins.iptvplayer.show_iframe.value
                        additionalParams['iframe_file_start'] = config.plugins.iptvplayer.iframe_file.value
                        additionalParams['iframe_file_end'] = config.plugins.iptvplayer.clear_iframe_file.value
                        if 'sh4' == config.plugins.iptvplayer.plarform.value:
                            additionalParams['iframe_continue'] = True
                        else:
                            additionalParams['iframe_continue'] = False

                    # the third argument is the start position, not a subtitle file (a path there broke
                    # the resume "--start" with a TypeError); the player finds the subtitle files next to the
                    # video itself (_autoEnableSubtitleFile)
                    if "exteplayer" == player:
                        self.session.openWithCallback(self.leaveMoviePlayer, IPTVExtMoviePlayer, playFileName, title, None, 'eplayer', additionalParams)
                    else:
                        self.session.openWithCallback(self.leaveMoviePlayer, IPTVExtMoviePlayer, playFileName, title, None, 'gstplayer', additionalParams)
                else:
                    self.session.openWithCallback(self.leaveMoviePlayer, IPTVStandardMoviePlayer, playFileName, title)
            elif self.localMode:
                if ret[1] == "remove":
                    try:
                        if not self.DM.isFileOfItem(item.fileName):
                            # (else a download has written the file since the Archive was read: it belongs to the list)
                            removeDownloadFiles(item.fileName)
                        for idx in range(len(self.localFiles)):
                            if item.fileName == self.localFiles[idx].fileName:
                                del self.localFiles[idx]
                                break
                        self.reloadList(True)
                    except Exception:
                        printExc()
            elif ret[1] == "continue":
                self.DM.continueDownloadItem(item.downloadIdx)
            elif ret[1] == "retry":
                self.DM.retryDownloadItem(item.downloadIdx)
            elif ret[1] == "stop":
                self.DM.stopDownloadItem(item.downloadIdx)
            elif ret[1] == "remove":
                # the download manager keeps off files that are not the item's own
                self.DM.removeDownloadItem(item.downloadIdx)
            elif ret[1] == "delet":
                self.DM.deleteDownloadItem(item.downloadIdx)
            elif ret[1] == "move":
                self.DM.moveToTopDownloadItem(item.downloadIdx)

    def getSelIndex(self):
        currSelIndex = self["list"].getCurrentIndex()
        return currSelIndex

    def getSelItem(self):
        currSelIndex = self["list"].getCurrentIndex()
        if not self.localMode:
            list = self.currList
        else:
            list = self.localFiles
        if len(list) <= currSelIndex:
            printDBG("ERROR: getSelItem there is no item with index: %d, listOfItems.len: %d" % (currSelIndex, len(list)))
            return None
        return list[currSelIndex]

    def getSelectedItem(self):
        sel = None
        try:
            sel = self["list"].l.getCurrentSelection()[0]
        except Exception:
            return None
        return sel

    def onStart(self):
        if self.started == 0:
            # pobierz liste
            self.started = 1
        return

    def createSummary(self):
        return colorSummaryIfWanted()

    def updateLcd(self):
        # outside the Archive a running download: the marked one, else the first; without one the marked row;
        # the manager's state on an empty list. Runs on every timer tick: the display is only written on a change
        try:
            items = self.localFiles if self.localMode else self.currList
            idx = self["list"].getCurrentIndex() or 0
            marked = items[idx] if idx < len(items) else None
            running = [] if self.localMode else [item for item in items if item.status == DMHelper.STS.DOWNLOADING]
            item = marked if not running or marked in running else running[0]
            if item is None:
                state = (_("E2iPlayer downloader"), -1, "", _("STARTED") if self.DM.isRunning() else _("STOPPED"))
            else:
                if item.status == DMHelper.STS.DOWNLOADING and not self.localMode:
                    right = formatBytes(item.downloadedSpeed, 1) + "/s"
                else:
                    size = item.fileSize if item.fileSize > 0 else item.downloadedSize
                    states = {DMHelper.STS.WAITING: _("PENDING"), DMHelper.STS.INTERRUPTED: _("ABORTED"),
                              DMHelper.STS.ERROR: _("DOWNLOAD ERROR")}
                    right = formatBytes(float(size), 1) if size > 0 else states.get(item.status, "")
                state = (item.fileName.split('/')[-1], int(item.downloadedProcent), "%d/%d" % (items.index(item) + 1, len(items)), right)
            if state != self.lcdLastState:
                self.lcdLastState = state
                title, percent, position, right = state
                lcdSetTitle(self, title)
                self["lcdProgress"].value = max(0, min(100, percent))
                self["lcdPercent"].setText("%d%%" % percent if percent >= 0 else "")
                self["lcdCurrTime"].setText(position)
                self["lcdRemained"].setText(right)
            self.updateLcdCover(item)
        except Exception:
            printExc()

    def updateLcdCover(self, item):
        # the LCD cover of the shown row, looked up when the row or its status changes (the sidecar .jpg comes
        # after the video); the summary on the display is told on a change
        key = None if item is None else (self.localMode, getattr(item, 'fileName', ''), getattr(item, 'status', None))
        if key == self.lcdCoverKey:
            return
        self.lcdCoverKey = key
        cover = self._lcdCoverPath(item)
        if cover != self.lcdCoverFile:
            self.lcdCoverFile = cover
            for summary in getattr(self, 'summaries', []):
                if hasattr(summary, 'setLcdCover'):
                    summary.setLcdCover(cover)

    @staticmethod
    def _lcdCoverPath(item, playFileName=None):
        # the sidecar .jpg next to the file (finished downloads, the Archive; playFileName = the file actually
        # played, e.g. .mp4 renamed to .mkv), while it downloads the link's sidecar picture from the icon cache
        # (the list showed it before the download started); '' without one
        if item is None:
            return ''
        try:
            for name in (playFileName, getattr(item, 'fileName', '')):
                if not name:
                    continue
                # Python 2: a unicode name with an umlaut ("Plan A - Die Rache der Überlebenden.mkv") made
                # os.stat() raise UnicodeEncodeError and the download had no LCD cover - the path as utf-8 str
                jpg = os_path.splitext(ensure_str(name))[0] + '.jpg'
                if os_path.isfile(jpg) and os_path.getsize(jpg) > 0:
                    return jpg
            meta = getattr(getattr(item, 'url', None), 'meta', None)
            if isinstance(meta, dict) and meta.get('e2i_sidecar_img'):
                return FindCachedIcon(meta['e2i_sidecar_img'])
        except Exception:
            printExc()
        return ''

    def reloadList(self, force=False):
        if not self.localMode:
            global gIPTVDM_listChanged
            if True == gIPTVDM_listChanged or force:
                printDBG("IPTV_DM_UI reload downloads list")
                self["list"].hide()
                gIPTVDM_listChanged = False
                # get current List from api
                self.currList = self.DM.getList()
                self["list"].setList([(x,) for x in self.currList])
                self["list"].show()
        elif force:
            printDBG("IPTV_DM_UI reload archive list")
            self["list"].hide()
            self["list"].setList([(x,) for x in self.localFiles])
            self["list"].show()
        self.updateLcd()
    #end reloadList

    def hideWindow(self):
        self.visible = False
        self.hide()

    def showWindow(self):
        self.visible = True
        self.show()

    def Error(self, error=None):
        pass

    def __event(self, ev):
        pass


class IPTVDMNotificationWidget(Screen):
    d_w = getDesktop(0).size().width() - 20
    #d_h = getDesktop(0).size().height()

    skin = """<screen name="IPTVDMNotificationWidget" position="%d,%d" zPosition="10" size="350,60" title="IPTVPlayer downloader" backgroundColor="#31000000" >
            <widget name="message_label" font="Regular;24" position="0,0" zPosition="2" valign="center" halign="center" size="350,60" backgroundColor="#31000000" transparent="1" />
        </screen>""" % (d_w - 350, 60)

    def __init__(self, session):
        Screen.__init__(self, session)
        self.skin = IPTVDMNotificationWidget.skin
        self['message_label'] = Label(_(" "))

    def setText(self, text):
        self['message_label'].setText(text)


class IPTVDMNotification():
    def __init__(self):
        self.dialog = None
        self.mainTimer = eTimer()
        self.mainTimer_conn = eConnectCallback(self.mainTimer.timeout, self.notifyHide)

    def dialogInit(self, session):
        printDBG("> IPTVDMNotification.dialogInit")
        self.dialog = session.instantiateDialog(IPTVDMNotificationWidget)

    def notifyHide(self):
        if self.dialog:
            self.dialog.setText("")
            self.dialog.hide()

    def showNotify(self, text):
        # "Show download notification" off: no "downloaded" / "error" message box
        if self.dialog and config.plugins.iptvplayer.IPTVDMShowNotification.value:
            printDBG("> IPTVDMNotification.showNotify[%s]" % text)
            self.dialog.setText(text)
            self.dialog.show()
            self.mainTimer.start(5000, 1)


gIPTVDMNotification = IPTVDMNotification()


def GetIPTVDMNotification():
    global gIPTVDMNotification
    return gIPTVDMNotification
