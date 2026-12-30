# -*- coding: utf-8 -*-
# Last Modified: 2026-10-12 - CH- after a jump opens the page before (78 -> 77) over the Jump row; EXIT goes a whole list level back over all paged pages.
# 2026-08-18 - Multi-tap T9 like in SearchHistoryEditor - Kamikaze24
# IplaPlayer based on SHOUTcast
#
#  $Id$
#
# 

from time import sleep as time_sleep
from os import remove as os_remove, path as os_path
from random import shuffle as random_shuffle
import traceback
import re

####################################################
#                   E2 components
####################################################
from skin import parseColor
from Screens.Screen import Screen
from Screens.MessageBox import MessageBox
from Screens.ChoiceBox import ChoiceBox
from Components.ActionMap import ActionMap
from Components.Label import Label
from Components.ScrollLabel import ScrollLabel
from Components.config import config, configfile
from Components.Sources.StaticText import StaticText
from Tools.BoundFunction import boundFunction
from Tools.LoadPixmap import LoadPixmap
from Plugins.Extensions.IPTVPlayer.components.iptvlcd import listSummaryIfWanted
from Tools.Directories import fileExists
from Tools.NumericalTextInput import NumericalTextInput
from enigma import getDesktop, eTimer

####################################################
#                   IPTV components
####################################################
from Plugins.Extensions.IPTVPlayer.components.iptvconfigmenu import ConfigMenu, GetMoviePlayer, GetListOfHostsNames, IsUpdateNeededForHostsChangesCommit
from Plugins.Extensions.IPTVPlayer.components.confighost import ConfigHostMenu, ConfigHostsMenu
from Plugins.Extensions.IPTVPlayer.components.configgroups import ConfigGroupsMenu

from Plugins.Extensions.IPTVPlayer.components.iptvfavouriteswidgets import IPTVFavouritesAddItemWidget, IPTVFavouritesMainWidget
from Plugins.Extensions.IPTVPlayer.tools.iptvfavourites import IPTVFavourites, getFavouritesIdentityKeys
from Plugins.Extensions.IPTVPlayer.tools import iptvdownloaded
from Plugins.Extensions.IPTVPlayer.tools import iptvpaging

from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdownloadercreator import IsUrlDownloadable
from Plugins.Extensions.IPTVPlayer.libs.pCommon import CParsingHelper, DescribeImageFile
from Plugins.Extensions.IPTVPlayer.libs.urlparser import urlparser
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import strwithmeta
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import FreeSpace as iptvtools_FreeSpace, \
                                                          mkdirs as iptvtools_mkdirs, GetIPTVPlayerVerstion, getIPTVplayerOPKGVersion, GetVersionNum, GetShortSystemInfo, \
                                                          printDBG, printExc, iptv_system, GetHostsList, IsHostEnabled, \
                                                          eConnectCallback, GetSkinsDir, GetIconDir, GetExtensionsDir, \
                                                          SortHostsList, GetHostsOrderList, CSearchHistoryHelper, IsExecutable, \
                                                          CMoviePlayerPerHost, GetFavouritesDir, CFakeMoviePlayerOption, GetAvailableIconSize, \
                                                          GetE2VideoModeChoices, GetE2VideoMode, SetE2VideoMode, TestTmpCookieDir, TestTmpJSCacheDir,\
                                                          ClearTmpCookieDir, ClearTmpJSCacheDir, SetTmpCookieDir, SetTmpJSCacheDir,\
                                                          GetEnabledHostsList, SaveHostsOrderList, GetHostsAliases, formatBytes, getExcMSG, \
                                                          findT9JumpIndex, rm, StripColorCodes, GITHUB_UPDATE_REPO, GetHostLoadInfo, \
                                                          ExtePlayer3Version, ExtePlayer3CoversBufferingReason, WarmExtePlayer3Info
from Plugins.Extensions.IPTVPlayer.tools.iptvhostgroups import IPTVHostsGroups
from Plugins.Extensions.IPTVPlayer.components.iptvhostpin import AskHostPin, ClearUnlockedHosts, HostNeedsPin, IsHostUnlocked
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdh import DMHelper
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvbuffui import E2iPlayerBufferingWidget
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdmapi import IPTVDMApi, DMItem
from Plugins.Extensions.IPTVPlayer.iptvupdate.updatemainwindow import IPTVUpdateWindow, UpdateMainAppImpl, getInstalledModScript

from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _, IPTVPlayerNeedInit, GetIPTVPlayerLastHostError, GetIPTVNotify, GetIPTVSleep, \
    isExceptionForUser, lastHostErrorText, SetIPTVPlayerActiveHostGetter

from Plugins.Extensions.IPTVPlayer.setup.iptvsetupwidget import IPTVSetupMainWidget
from Plugins.Extensions.IPTVPlayer.setup.iptvsetupimpl import SETUP_VERSION
from Plugins.Extensions.IPTVPlayer.components.iptvplayer import IPTVStandardMoviePlayer, IPTVMiniMoviePlayer
from Plugins.Extensions.IPTVPlayer.components.iptvextmovieplayer import IPTVExtMoviePlayer
from Plugins.Extensions.IPTVPlayer.components.iptvpictureplayer import IPTVPicturePlayerWidget
from Plugins.Extensions.IPTVPlayer.components.iptvlist import IPTVMainNavigatorList, IPTVLinkChoiceBoxList
from Plugins.Extensions.IPTVPlayer.components.articleview import ArticleView
from Plugins.Extensions.IPTVPlayer.components.iptvarticlerichvisualizer import IPTVArticleRichVisualizer
from Plugins.Extensions.IPTVPlayer.components.ihost import IHost, CDisplayListItem, RetHost, CUrlItem, ArticleContent, CFavItem
from Plugins.Extensions.IPTVPlayer.components.iconmenager import IconMenager, IconLogName
from Plugins.Extensions.IPTVPlayer.components.cover import Cover, Cover3
from Plugins.Extensions.IPTVPlayer.components.iptvchoicebox import IPTVChoiceBoxWidget, IPTVChoiceBoxItem
import Plugins.Extensions.IPTVPlayer.components.asynccall as asynccall
from Plugins.Extensions.IPTVPlayer.components.playerselector import PlayerSelectorWidget
from Plugins.Extensions.IPTVPlayer.components.e2ivkselector import GetVirtualKeyboard
from Plugins.Extensions.IPTVPlayer.components.searchhistoryeditor import SearchHistoryEditor
######################################################
from Plugins.Extensions.IPTVPlayer.p2p3.manipulateStrings import ensure_str
from Plugins.Extensions.IPTVPlayer.p2p3.pVer import isPY2, pVersion
if not isPY2():
    basestring = str
    from importlib import reload
######################################################
gDownloadManager = None

# list entries that only page through the list they sit in
PAGER_TYPES = (CDisplayListItem.TYPE_NEXT, CDisplayListItem.TYPE_JUMP, CDisplayListItem.TYPE_FIRST,
               CDisplayListItem.TYPE_PREVIOUS, CDisplayListItem.TYPE_LAST)


class CategoryPathEntry(str):
    # one step of the header path. A pager step (next page, jump, first page ...) adds no name of its own,
    # it only changes the page shown at the end of the path: "Search results > Page: 12", not
    # "Search results > Next page (x3) > Jump > Next page".
    pagerKind = ''
    item = None  # the pager entry chosen
    page = None
    last = False
    lastPage = None  # the highest page of the list when the host knows it: "Page: 2/12"


def PagerKind(item):
    # the pager type of a list entry ('' when it is none): most hosts use the item type, some keep
    # TYPE_CATEGORY and mark their pager entries with the imageType
    kind = getattr(item, 'type', '')
    if kind not in PAGER_TYPES:
        kind = getattr(item, 'imageType', '')
    return kind if kind in PAGER_TYPES else ''


def ListPage(entry, previousPage, items):
    # (page number or None, last page, highest page or None) of a list that was just opened through entry;
    # a list reached by paging that has no "Next page" entry any more is the last page. The highest page
    # comes from the "Next page" entry (lastPage), set only by hosts that know it
    page = _ListPageNumber(entry, previousPage, items)
    nexts = [item for item in items if PagerKind(item) == CDisplayListItem.TYPE_NEXT]
    last = bool(getattr(entry, 'pagerKind', '')) and not nexts
    lastPage = getattr(nexts[0], 'lastPage', None) if nexts else None
    if not (isinstance(lastPage, int) and page and page < lastPage):
        lastPage = None
    return page, last, lastPage


def _ListPageNumber(entry, previousPage, items):
    nextPage = None
    hasNext = False
    for item in items:
        if PagerKind(item) == CDisplayListItem.TYPE_NEXT:
            hasNext = True
            # a "Next page" entry with 'page' knows the page it leads to - also after a jump
            nextPage = getattr(item, 'listPage', None)
            break
    if isinstance(nextPage, int) and 1 < nextPage:
        return nextPage - 1
    kind = getattr(entry, 'pagerKind', '')
    if not kind:
        return 1 if hasNext else None
    target = getattr(getattr(entry, 'item', None), 'listPage', None)
    if isinstance(target, int) and 0 < target:
        return target
    for item in items:
        # a list without "Next page" (its last page, reached by a jump): its own Jump row knows the page
        if PagerKind(item) == CDisplayListItem.TYPE_JUMP and isinstance(getattr(item, 'currentPage', None), int):
            return item.currentPage
    if kind == CDisplayListItem.TYPE_FIRST:
        return 1
    if previousPage and kind == CDisplayListItem.TYPE_NEXT:
        return previousPage + 1
    if previousPage and kind == CDisplayListItem.TYPE_PREVIOUS and 1 < previousPage:
        return previousPage - 1
    return None


def _shortenName(name, maxLen):
    # cut by characters, not bytes: on Python 2 the names are utf-8 str
    if isPY2():
        text = name.decode('utf-8', 'ignore')
        return ensure_str(text[:maxLen - 1].rstrip() + u'\u2026') if maxLen < len(text) else name
    return (name[:maxLen - 1].rstrip() + u'\u2026') if maxLen < len(name) else name


def CategoryPath(title, categoryList, pageLabel, lastLabel, maxLen=0):
    # the header path: repeated names as "(xN)", pager steps left out, the current page at the end;
    # maxLen > 0 shortens every longer name to maxLen characters
    def _getCat(cat, num):
        if '' == cat:
            return ''
        if 0 < maxLen:
            cat = _shortenName(cat, maxLen)
        cat = ' > ' + cat
        if 1 < num:
            cat += (' (x%d)' % num)
        return cat

    path = title
    prevCat = ''
    prevNum = 0
    for cat in categoryList:
        if getattr(cat, 'pagerKind', ''):
            continue
        if prevCat != cat:
            path += _getCat(prevCat, prevNum)
            prevCat = cat
            prevNum = 1
        else:
            prevNum += 1
    path += _getCat(prevCat, prevNum)
    entry = categoryList[-1] if categoryList else None
    page = getattr(entry, 'page', None)
    if getattr(entry, 'last', False):
        path += ' > %s %s' % (pageLabel, ('%s (%d)' % (lastLabel, page)) if page else lastLabel)
    elif page and getattr(entry, 'lastPage', None):
        path += ' > %s %d/%d' % (pageLabel, page, entry.lastPage)
    elif page:
        path += ' > %s %d' % (pageLabel, page)
    return path


class E2iPlayerWidget(Screen):
    if getIPTVplayerOPKGVersion() != '':
        IPTV_VERSION = '%s / %s' % (GetIPTVPlayerVerstion(), getIPTVplayerOPKGVersion())
    else:
        IPTV_VERSION = GetIPTVPlayerVerstion()
    screenwidth = getDesktop(0).size().width()
    if screenwidth and screenwidth == 1920:
        sv = (1770, 930, 45, 15, 45, 45, GetIconDir("red.png"), 428, 15, 45, 45, GetIconDir("green.png"), 818, 15, 45, 45, GetIconDir("yellow.png"), 1208, 15, 45, 45, GetIconDir("blue.png"), 98, 15, 315, 41, 30, 488, 15, 315, 41, 30, 878, 15, 315, 41, 30, 1329, 15, 315, 41, 30, 8, 75, 1767, 41, 30, 0, 255, 1770, 182, 30, 428, 120, 1335, 560, 8, 690, 1767, 240, 30, 8, 120, 417, 555, 1583, 7, 180, 60, 8, 683, 1767, 3, 0, 0, 1770, 930, 240, 840, 300, 16, 16, 840, 300, 16, 16, 856, 300, 16, 16, 872, 300, 16, 16, 888, 300, 16, 16)
    else:
        sv = (1180, 620, 30, 10, 30, 30, GetIconDir("red.png"), 285, 10, 30, 30, GetIconDir("green.png"), 545, 10, 30, 30, GetIconDir("yellow.png"), 805, 10, 30, 30, GetIconDir("blue.png"), 65, 10, 210, 27, 20, 325, 10, 210, 27, 20, 585, 10, 210, 27, 20, 846, 10, 210, 27, 20, 10, 50, 1170, 27, 20, 0, 170, 1180, 121, 20, 285, 85, 890, 351, 5, 460, 1170, 160, 20, 5, 80, 278, 370, 1055, 5, 120, 40, 5, 455, 1170, 2, 0, 0, 1180, 620, 160, 560, 200, 16, 16, 560, 200, 16, 16, 576, 200, 16, 16, 592, 200, 16, 16, 608, 200, 16, 16)
    skin = """
        <screen position="center,center" size="%d,%d" title="E2iPlayer" flags="wfNoBorder" backgroundColor="#40000000">
        <ePixmap position="%d,%d" zPosition="4" size="%d,%d" pixmap="%s" transparent="1" alphatest="on"/>
        <ePixmap position="%d,%d" zPosition="4" size="%d,%d" pixmap="%s" transparent="1" alphatest="on"/>
        <ePixmap position="%d,%d" zPosition="4" size="%d,%d" pixmap="%s" transparent="1" alphatest="on"/>
        <ePixmap position="%d,%d" zPosition="4" size="%d,%d" pixmap="%s" transparent="1" alphatest="on"/>
        <widget render="Label" source="key_red" position="%d,%d" size="%d,%d" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;%d" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1"/>
        <widget render="Label" source="key_green" position="%d,%d" size="%d,%d" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;%d" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1"/>
        <widget render="Label" source="key_yellow" position="%d,%d" size="%d,%d" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;%d" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1"/>
        <widget render="Label" source="key_blue" position="%d,%d" size="%d,%d" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;%d" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1"/>
        <widget name="headertext" position="%d,%d" zPosition="1" size="%d,%d" font="Regular;%d" transparent="1" backgroundColor="#00000000"/>
        <widget name="statustext" position="%d,%d" zPosition="1" size="%d,%d" font="Regular;%d" halign="center" valign="center" transparent="1" backgroundColor="#00000000"/>
        <widget name="list" position="%d,%d" zPosition="2" size="%d,%d" enableWrapAround="1" scrollbarMode="showOnDemand" transparent="1" backgroundColor="#00000000"/>
        <widget name="console" position="%d,%d" zPosition="1" size="%d,%d" font="Regular;%d" transparent="1" backgroundColor="#00000000"/>
        <widget name="cover" zPosition="2" position="%d,%d" size="%d,%d" alphatest="blend"/>
        <widget name="playerlogo" zPosition="4" position="%d,%d" size="%d,%d" alphatest="blend"/><eLabel position="%d,%d" size="%d,%d" backgroundColor="#818181"/>
        <widget name="sequencer" position="%d,%d" zPosition="6" size="%d,%d" font="Regular;%d" halign="center" valign="center" transparent="1" backgroundColor="#00000000"/>
        <widget name="spinner" zPosition="2" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend"/>
        <widget name="spinner_1" zPosition="1" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend"/>
        <widget name="spinner_2" zPosition="1" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend"/>
        <widget name="spinner_3" zPosition="1" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend"/>
        <widget name="spinner_4" zPosition="1" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend"/>
        </screen>""" % sv

    def __init__(self, session):
        printDBG("!!!!! E2iPlayerWidget.__init__ IPTV_VERSION[%s], CPU:%s, PYTHON:%s %s !!!!!\n" % (E2iPlayerWidget.IPTV_VERSION,
                                                                                                    config.plugins.iptvplayer.plarform.value,
                                                                                                    pVersion(),
                                                                                                    GetShortSystemInfo()
                                                                                                   ))
        self.session = session
        self.skinResolutionType = 'sd'
        screenwidth = getDesktop(0).size().width()
        if screenwidth:
            if screenwidth > 1900:
                self.skinResolutionType = 'hd'
            elif screenwidth > 1200:
                self.skinResolutionType = 'hd_ready'

        selSkin = config.plugins.iptvplayer.skin.value
        if selSkin in ['Auto', 'auto']:
            if self.getSkinResolutionType() == 'hd':
                selSkin = 'halidri1080p1'
            else:
                selSkin = 'rafalcoo1'

        path = GetSkinsDir(selSkin) + "/playlist.xml"
        printDBG("Playlist skin path [%s]" % path)
        if fileExists(path):
            try:
                with open(path, "r") as f:
                    self.skin = f.read()
                    f.close()
            except Exception:
                printExc("Skin read error: " + path)

        Screen.__init__(self, session)
        self.recorderMode = False #j00zek

        self.currentService = self.session.nav.getCurrentlyPlayingServiceReference()
        if config.plugins.iptvplayer.disable_live.value:
            self.session.nav.stopService()

        self["key_red"] = StaticText(_("Exit"))
        self["key_green"] = StaticText(_("Download"))

        self["key_yellow"] = StaticText(_("Refresh"))
        self["key_blue"] = StaticText(_("More"))

        self["list"] = IPTVMainNavigatorList()
        self["list"].connectSelChanged(self.onSelectionChanged)
        self["statustext"] = Label("Loading...")
        self["actions"] = ActionMap(["IPTVPlayerListActions", "WizardActions", "DirectionActions", "ColorActions", "NumberActions"],
        {
            "red": self.red_pressed,
            "green": self.green_pressed,
            "yellow": self.yellow_pressed,
            "blue": self.blue_pressed,
            "ok": self.ok_pressed,
            "back": self.back_pressed,
            "info": self.info_pressed,

            "0": self.ok_pressed0,
            "1": self.keyT9_1,
            "2": self.keyT9_2,
            "3": self.keyT9_3,
            "4": self.keyT9_4,
            "5": self.keyT9_5,
            "6": self.keyT9_6,
            "7": self.keyT9_7,
            "8": self.keyT9_8,
            "9": self.keyT9_9,

            "play": self.startAutoPlaySequencer,
            "menu": self.menu_pressed,
            "tools": self.blue_pressed,
            "record": self.green_pressed,
            "pageUp": self.pageup_pressed,
            "pageDown": self.pagedown_pressed,
        }, -1)

        self["headertext"] = Label()
        self["console"] = Label()
        self["sequencer"] = Label()

        self["cover"] = Cover()
        self["cover"].hide()
        self["playerlogo"] = Cover()

        try:
            for idx in range(5):
                spinnerName = "spinner"
                if idx:
                    spinnerName += '_%d' % idx
                self[spinnerName] = Cover3()
        except Exception:
            printExc()

        # Check for plugin update
        self.lastPluginVersion = ''
        self.checkUpdateConsole = None
        self.checkUpdateTimer = eTimer()
        self.checkUpdateTimer_conn = eConnectCallback(self.checkUpdateTimer.timeout, self.__requestCheckUpdate)
        self.checkUpdateTimer_interval = 1000 * 60 * 60 * 2 # 2h
        self.__requestCheckUpdate()

        self.spinnerPixmap = [LoadPixmap(GetIconDir('radio_button_on.png')), LoadPixmap(GetIconDir('radio_button_off.png'))]
        self.useAlternativePlayer = False

        self.showMessageNoFreeSpaceForIcon = False
        self.iconMenager = None
        if config.plugins.iptvplayer.showcover.value:
            if not os_path.exists(config.plugins.iptvplayer.SciezkaCache.value):
                iptvtools_mkdirs(config.plugins.iptvplayer.SciezkaCache.value)

            if iptvtools_FreeSpace(config.plugins.iptvplayer.SciezkaCache.value, 10):
                self.iconMenager = IconMenager(True)
            else:
                self.showMessageNoFreeSpaceForIcon = True
                self.iconMenager = IconMenager(False)
            self.iconMenager.setUpdateCallBack(self.checkIconCallBack)
        self.showHostsErrorMessage = True

        # the captcha windows (MyE2i) name the host their request comes from
        SetIPTVPlayerActiveHostGetter(self._getRowsHostName)
        self.onClose.append(self.__onClose)
        #self.onLayoutFinish.append(self.onStart)
        self.onShow.append(self.onStart)
        self.onShown.append(self.updateLcdItem)

        #Defs
        self.searchPattern = CSearchHistoryHelper.loadLastPattern()[1]
        self.searchType = None
        self.workThread = None
        self.group = None
        self.groupObj = None
        self.host = None
        self.hostName = ''
        self.hostTitle = ''
        self.hostFavTypes = []

        self.nextSelIndex = 0
        self.currSelIndex = 0

        self.prevSelList = []
        self.categoryList = []

        self.currList = []
        self.currItem = CDisplayListItem()
        self.favouritesCurrentGroupId = ''

        # global (not per-host) memory of the last selected search-history entry,
        # see _rememberHistorySelection()/_restoreHistorySelection()
        self._lastHistorySelection = None
        self._isLoadingList = False

        self.visible = True
        self.bufferSize = config.plugins.iptvplayer.requestedBuffSize.value * 1024 * 1024

        #################################################################
        #                      Inits for Proxy Queue
        #################################################################

        # register function in main Queue
        if None is asynccall.gMainFunctionsQueueTab[0]:
            asynccall.gMainFunctionsQueueTab[0] = asynccall.CFunctionProxyQueue(self.session)
        asynccall.gMainFunctionsQueueTab[0].clearQueue()
        asynccall.gMainFunctionsQueueTab[0].setProcFun(self.doProcessProxyQueueItem)

        # main Queue
        self.mainTimer = eTimer()
        self.mainTimer_conn = eConnectCallback(self.mainTimer.timeout, self.processProxyQueue)
        # every 100ms Proxy Queue will be checked
        self.mainTimer_interval = 100
        self.mainTimer.start(self.mainTimer_interval, True)

        # delayed decode cover timer
        self.decodeCoverTimer = eTimer()
        self.decodeCoverTimer_conn = eConnectCallback(self.decodeCoverTimer.timeout, self.doStartCoverDecode)
        self.decodeCoverTimer_interval = 100
        # a local (file://) picture the loader could not show: its red X is not in the IconMenager's failed list,
        # so updateCover() needs to know which item asked for it
        self.localCoverErrorIcon = None

        # spinner timer
        self.spinnerTimer = eTimer()
        self.spinnerTimer_conn = eConnectCallback(self.spinnerTimer.timeout, self.updateSpinner)
        self.spinnerTimer_interval = 200
        self.spinnerEnabled = False

        #################################################################

        #################################################################
        #                      Inits for IPTV Download Manager
        #################################################################
        global gDownloadManager
        if None is gDownloadManager:
            from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdmui import GetIPTVDMNotification
            GetIPTVDMNotification().dialogInit(session)
            printDBG('============Initialize Download Menager============')
            gDownloadManager = IPTVDMApi(2, int(config.plugins.iptvplayer.IPTVDMMaxDownloadItem.value), GetIPTVDMNotification)
            if config.plugins.iptvplayer.IPTVDMRunAtStart.value:
                gDownloadManager.runWorkThread()
        # transient state for the "Select link" screen: the full list of mirrors
        # currently shown (so a resolve failure can reopen it with the failed one
        # marked) and the mirror currently being resolved. Both reset naturally
        # whenever a fresh mirror list is fetched from the host.
        self._currentLinkOptions = None
        self._resolvingLinkItem = None
        # Auto playing sequencer
        self.autoPlaySeqStarted = False
        self.autoPlaySeqTimer = eTimer()
        self.autoPlaySeqTimer_conn = eConnectCallback(self.autoPlaySeqTimer.timeout, self.autoPlaySeqTimerCallBack)
        self.autoPlaySeqTimerValue = 0

        self.activePlayer = None
        self.canRandomizeList = False

        self.prevVideoMode = None
        # MENU -> "Trailer" (iptvtrailer.py), made on first use
        self.trailer = None
        # no handleTimeout: we act on every press immediately (list jump,
        # not text composition), so the commit-after-timeout callback and
        # its eTimer aren't needed - only the digit-cycling in getKey() is.
        # Separate instances per list context: NumericalTextInput only resets
        # its letter-cycle position when a DIFFERENT digit is pressed, so
        # sharing one instance between the search-history and main-list T9
        # jump would leak cycle state across an unrelated list switch (e.g.
        # pressing '2' in the history list, then '2' again in the main list,
        # would resume the cycle at 'b' instead of restarting at 'a').
        self.t9HistoryInput = NumericalTextInput(handleTimeout=False)
        self.t9MainListInput = NumericalTextInput(handleTimeout=False)

        # test if path for js and cookies temporary files
        # is writable, without this plugin can not works
        try:
            TestTmpCookieDir()
            TestTmpJSCacheDir()
            ClearTmpCookieDir()
            ClearTmpJSCacheDir()
        except Exception as e:
            SetTmpCookieDir()
            SetTmpJSCacheDir()
            msg1 = _("Critical Error - cookie can't be saved!")
            msg2 = _("Last error:\n%s") % str(e)
            msg3 = _("Please make sure that the folder for cache data (set in the configuration) is writable.")
            GetIPTVNotify().push('%s\n\n%s\n\n%s' % (msg1, msg2, msg3), 'error', 20)

        self.statusTextValue = ""
        self.enabledHostsListOld = []
        asynccall.SetMainThreadId()

        self.checkWrongImage = True
        self.downloadable = False
        self.colorEnabled = parseColor("#FFFFFF")
        self.colorDisabled = parseColor("#808080")

        self.hostsAliases = GetHostsAliases()
    #end def __init__(self, session):

    def updateDownloadButton(self):
        self.downloadable = False
        try:
            if self["list"].visible:
                item = self.getSelItem()
                self.downloadable = self.isDownloadableType(item.type)
                if self.downloadable and item and item.urlItems and item.urlItems[0].url.startswith('file://'):  # workaround for LocalMedia
                    self.downloadable = False
        except Exception:
            printExc()

        self["key_green"].setText(_("Download") if self.downloadable else "")

    def getSkinResolutionType(self):
        return self.skinResolutionType

    def setStatusTex(self, msg):
        self.statusTextValue = msg
        self["statustext"].setText(msg)

    def __del__(self):
        printDBG("E2iPlayerWidget.__del__")

    def stopTorrServer(self):
        # only the TorrServer E2iPlayer started, and not while the download manager still fetches from it
        if not config.plugins.iptvplayer.torrserver_stop_on_exit.value:
            return
        try:
            from Plugins.Extensions.IPTVPlayer.libs import torrserver
            baseUrl = torrserver.getBaseUrl()
            if gDownloadManager is not None and any(str(item.url).startswith(baseUrl) for item in gDownloadManager.queueUD + gDownloadManager.queueDQ):
                return
            torrserver.stopOwnServer()
        except Exception:
            printExc()

    def __onClose(self):
        SetIPTVPlayerActiveHostGetter(None)
        if self.trailer is not None:
            self.trailer.close()
            self.trailer = None
        # a PIN protected host asks again on the next start
        ClearUnlockedHosts()
        self.stopTorrServer()
        self.session.nav.playService(self.currentService)
        self["list"].disconnectSelChanged(self.onSelectionChanged)
        if None is not self.checkUpdateConsole:
            self.checkUpdateConsole.terminate()
        if None is not self.iconMenager:
            self.iconMenager.setUpdateCallBack(None)
            self.iconMenager.clearDQueue()
            self.iconMenager = None
        self.checkUpdateTimer_conn = None
        self.checkUpdateTimer = None
        self.mainTimer_conn = None
        self.mainTimer = None
        self.decodeCoverTimer_conn = None
        self.decodeCoverTimer = None
        self.spinnerTimer_conn = None
        self.spinnerTimer = None

        try:
            self.stopAutoPlaySequencer()
            self.autoPlaySeqTimer_conn = None
            self.autoPlaySeqTimer = None
        except Exception:
            printExc()

        try:
            asynccall.gMainFunctionsQueueTab[0].setProcFun(None)
            asynccall.gMainFunctionsQueueTab[0].clearQueue()
            with open("/proc/sys/vm/drop_caches", "w") as f:
                f.write("1")
        except Exception:
            printExc()
        self.activePlayer = None

    def isPlayableType(self, type):
        if type in [CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_AUDIO, CDisplayListItem.TYPE_ARTICLE, CDisplayListItem.TYPE_PICTURE]:
            return True
        else:
            return False

    def isDownloadableType(self, type):
        if type in [CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_AUDIO, CDisplayListItem.TYPE_DATA]:
            return True
        else:
            return False

    def loadSpinner(self):
        try:
            if "spinner" in self:
                self["spinner"].setPixmap(self.spinnerPixmap[0])
                for idx in range(4):
                    spinnerName = 'spinner_%d' % (idx + 1)
                    self[spinnerName].setPixmap(self.spinnerPixmap[1])
        except Exception:
            printExc()

    def showSpinner(self):
        if None is not self.spinnerTimer:
            self._setSpinnerVisibility(True)
            self.spinnerTimer.start(self.spinnerTimer_interval, True)

    def hideSpinner(self):
        self._setSpinnerVisibility(False)

    def _setSpinnerVisibility(self, visible=True):
        self.spinnerEnabled = visible
        try:
            if "spinner" in self:
                for idx in range(5):
                    spinnerName = "spinner"
                    if idx:
                        spinnerName += '_%d' % idx
                    self[spinnerName].visible = visible
        except Exception:
            printExc()

    def updateSpinner(self):
        try:
            if self.spinnerEnabled and None is not self.workThread:
                if self.workThread.isAlive():
                    timeout = GetIPTVSleep().getTimeout()
                    if timeout > 0:
                        if timeout > 1:
                            msg = _("wait %s seconds") % timeout
                        else:
                            msg = _("wait %s second") % timeout
                        msg = '%s (%s)' % (self.statusTextValue, msg)
                        self["statustext"].setText(msg)
                    else:
                        self["statustext"].setText(self.statusTextValue)

                    if "spinner" in self:
                        x, y = self["spinner"].getPosition()
                        x += self["spinner"].getWidth()
                        if x > self["spinner_4"].getPosition()[0]:
                            x = self["spinner_1"].getPosition()[0]
                        self["spinner"].setPosition(x, y)
                    if None is not self.spinnerTimer:
                        self.spinnerTimer.start(self.spinnerTimer_interval, True)
                        return
                elif not self.workThread.isFinished():
                    message = '===============================================\n                 EXCEPTION ABOVE\n===============================================\n'
                    message += _('It seems that the host "%s" has crashed.') % self.hostName
                    message += '\n==============================================='
                    printDBG(message)
                    if self.hostName not in GetHostsList(fromList=True, fromHostFolder=False):
                        message = _('It seems that the host "%s" has crashed.') % self.hostName
                        message += _('\nThis host is not integral part of the E2iPlayer plugin.\nIt is not supported by E2iPlayer team.')
                        self.session.open(MessageBox, message, type=MessageBox.TYPE_ERROR)
                    else:
                        # the old crash report server (vline) is gone: only the message
                        message = _('It seems that the host "%s" has crashed.') % self.hostName
                        message += "\n"
                        message += _('\nMake sure you are using the latest version of the plugin.')
                        self.session.openWithCallback(self.hostCrashClosed, MessageBox, text=message, type=MessageBox.TYPE_ERROR)
            self.hideSpinner()
        except Exception:
            printExc()

    def hostCrashClosed(self, ret=None):
        try:
            self.workThread = None
            self.prevSelList = []
            self.back_pressed()
        except Exception:
            printExc()

    def processIPTVNotify(self, callbackArg1=None, callbackArg2=None):
        try:
            notifyObj = GetIPTVNotify()
            if not notifyObj.isEmpty():
                notification = notifyObj.pop()
                if notification:
                    typeMap = {
                        'info': MessageBox.TYPE_INFO,
                        'error': MessageBox.TYPE_ERROR,
                        'warning': MessageBox.TYPE_WARNING,
                    }
                    self.session.openWithCallback(self.processIPTVNotify, MessageBox, notification.message, type=typeMap.get(notification.type, MessageBox.TYPE_INFO), timeout=notification.timeout)
                    return
        except Exception:
            printExc()
        self.processProxyQueue()

    def processProxyQueue(self):
        if None is not self.mainTimer:
            funName = asynccall.gMainFunctionsQueueTab[0].peekClientFunName()
            notifyObj = GetIPTVNotify()
            if funName is not None and notifyObj is not None and not notifyObj.isEmpty() and funName in ['showArticleContent', 'selectMainVideoLinks', 'selectResolvedVideoLinks', 'reloadList']:
                self.processIPTVNotify()
            else:
                asynccall.gMainFunctionsQueueTab[0].processQueue()
                self.mainTimer.start(self.mainTimer_interval, True)
        return

    def doProcessProxyQueueItem(self, item):
        try:
            if None is item.retValue[0] or self.workThread == item.retValue[0]:
                if isinstance(item.retValue[1], asynccall.CPQParamsWrapper):
                    getattr(self, item.clientFunName)(*item.retValue[1])
                else:
                    getattr(self, item.clientFunName)(item.retValue[1])
            else:
                printDBG('doProcessProxyQueueItem callback from old workThread[%r][%s]' % (self.workThread, item.retValue))
        except Exception:
            printExc()

    def getArticleContentCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("showArticleContent", [thread, ret])

    def selectHostVideoLinksCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("selectMainVideoLinks", [thread, ret])

    def getResolvedURLCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("selectResolvedVideoLinks", [thread, ret])

    def callbackGetList(self, addParam, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("reloadList", [thread, {'add_param': addParam, 'ret': ret}])

    # method called from IconMenager when a new icon has been dowlnoaded
    def checkIconCallBack(self, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("displayIcon", [None, ret])

    def isInWorkThread(self):
        return None is not self.workThread and (not self.workThread.isFinished() or self.workThread.isAlive())

    def red_pressed(self):
        self.stopAutoPlaySequencer()
        self.close()
        return

    def green_pressed(self):
        self.stopAutoPlaySequencer()
        self.updateDownloadButton()
        self.recorderMode = self.downloadable
        if self.downloadable:
            self.ok_pressed('green')

    def yellow_pressed(self):
        self.stopAutoPlaySequencer()
        self.getRefreshedCurrList()
        return

    def blue_pressed(self):
        # For Keyboard test
        #if False:
        #    from Plugins.Extensions.IPTVPlayer.components.e2ivksuggestion import AutocompleteSearch
        #    from Plugins.Extensions.IPTVPlayer.suggestions.google import SuggestionsProvider
        #    self.session.open(GetVirtualKeyboard(), additionalParams={'autocomplete':AutocompleteSearch(SuggestionsProvider(True))})
        #    return

        # For subtitles test
        if False:
            from Plugins.Extensions.IPTVPlayer.components.iptvsubdownloader import IPTVSubDownloaderWidget
            self.session.open(IPTVSubDownloaderWidget, params={'movie_title': 'elementary s02e03'})
            return

        self.stopAutoPlaySequencer()
        options = []

        canAddUserLink = False
        try:
            currSelIndex = self.getSelIndex()
            if currSelIndex > -1 and hasattr(self.host, 'canAddToUserLinks') and self.host.canAddToUserLinks(currSelIndex):
                canAddUserLink = True
        except Exception:
            printExc()

        if canAddUserLink:
            options.append((_("Zu Benutzer-Links hinzufügen"), "ADD_USER_LINK"))
            if hasattr(self.host, 'editUserLinks'):
                options.append((_("Benutzer-Links bearbeiten"), "EDIT_USER_LINKS"))

        if -1 < self.canByAddedToFavourites()[0]:
            options.append((_("Add item to favourites"), "ADD_FAV"))
            options.append((_("Edit favourites"), "EDIT_FAV"))
        elif 'favourites' == self.hostName:
            options.append((_("Edit favourites"), "EDIT_FAV"))
            options.append((_("Remove from favourites"), "DELETE_FAV"))

        if not canAddUserLink:
            try:
                if hasattr(self.host, 'editUserLinks'):
                    options.append((_("Benutzer-Links bearbeiten"), "EDIT_USER_LINKS"))
            except Exception:
                printExc()

        if None is not self.activePlayer.get('player', None):
            title = _('Change active movie player')
        else:
            title = _('Set active movie player')
        options.append((title, "SetActiveMoviePlayer"))

        if self.canRandomizeList and self.visible and len(self.currList) and not self.isInWorkThread():
            options.append((_('Randomize a playlist'), "RandomizePlayableItems"))
            options.append((_('Reverse a playlist'), "ReversePlayableItems"))

        self.hostActions = []
        # every host has settings: at least its PIN protection
        options.append((_("Configure host"), "HostConfig"))
        try:
            host = __import__('Plugins.Extensions.IPTVPlayer.hosts.host' + self.hostName, globals(), locals(), ['GetHostActions'], 0) #both p2&p3 accepts absolute imports (level=0)
            if hasattr(host, 'GetHostActions'):
                self.hostActions = host.GetHostActions()
                for idx in range(len(self.hostActions)):
                    options.append((self.hostActions[idx][0], "HostAction_%d" % idx))
        except Exception:
            printExc('WARNING')
        if hasattr(self.host.host, 'history'):
            options.append((_("Edit search history"), "EditSearchHistory"))
        options.append((_("Info"), "info"))
        options.append((_("Download manager"), "IPTVDM"))
        options.append((_("Exit"), "CLOSE"))
        self.session.openWithCallback(self.blue_pressed_next, ChoiceBox, title=_("Select option"), list=options)

    def pause_pressed(self):
        printDBG('pause_pressed')
        self.stopAutoPlaySequencer()

    def startAutoPlaySequencer(self):
        if not self.autoPlaySeqStarted:
            self.autoPlaySeqStarted = True
            self.autoPlaySequencerNext(False)

    def stopAutoPlaySequencer(self):
        if self.autoPlaySeqStarted:
            if not config.plugins.iptvplayer.disable_live.value:
                self.session.nav.playService(self.currentService)

            if config.plugins.iptvplayer.autoplay_start_delay.value == 0:
                self.showWindow()

            self.autoPlaySeqTimer.stop()
            self["sequencer"].setText("")
            self.autoPlaySeqStarted = False
            return True
        return False

    def autoPlaySequencerNext(self, goToNext=True):
        if not self.autoPlaySeqStarted:
            printDBG("ERROR in autoPlaySequencerNext - sequencer stopped")
            return

        idx = self.getSelIndex()
        if -1 != idx:
            # find next playable item
            if goToNext:
                idx += 1
                if config.plugins.iptvplayer.autoplay_start_delay.value == 0:
                    self.hideWindow()

            while idx < len(self.currList):
                if self.currList[idx].type in [CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_AUDIO, CDisplayListItem.TYPE_PICTURE, CDisplayListItem.TYPE_MORE] and not self._itemNeedsPin(self.currList[idx]):
                    break
                else:
                    idx += 1
            if idx < len(self.currList):
                self["list"].moveToIndex(idx)
                self.sequencerPressOK()
                return
        self.stopAutoPlaySequencer()

    def sequencerPressOK(self):
        self.autoPlaySeqTimerValue = config.plugins.iptvplayer.autoplay_start_delay.value

        if self.autoPlaySeqTimerValue == 0:
            self.ok_pressed('sequencer')
        else:
            self["sequencer"].setText(str(self.autoPlaySeqTimerValue))
            self.autoPlaySeqTimer.start(1000)

    def autoPlaySeqTimerCallBack(self):
        self.autoPlaySeqTimerValue -= 1
        if self.autoPlaySeqTimerValue > 0:
            self["sequencer"].setText(str(self.autoPlaySeqTimerValue))
        else:
            self["sequencer"].setText("")
            self.autoPlaySeqTimer.stop()
            self.ok_pressed('sequencer')

    def checkAutoPlaySequencer(self):
        if self.autoPlaySeqStarted:
            self.autoPlaySequencerNext()
            return True
        return False

    def blue_pressed_next(self, ret):
        TextMSG = ''
        if ret:
            if ret[1] == "info": #information about plugin
                try:
                    from Plugins.Extensions.IPTVPlayer.components.iptvplayerinfoview import OpenInfoView
                    if OpenInfoView(self.session):
                        return
                except Exception:
                    printExc()
                # fallback - the plain "About" MessageBox
                TextMSG = _("Lead programmer: ") + "\n\t- samsamsam\n"
                TextMSG += _("www: ") + "\n\t- https://github.com/oe-mirrors/e2iplayer-zadmario\n"
                TextMSG += _("Developers: ")
                developersTab = [{'nick': 'zdzislaw22', },
                                 {'nick': 'mamrot', },
                                 {'nick': 'MarcinO', },
                                 {'nick': 'skalita', },
                                 {'nick': 'atilaks', },
                                 {'nick': 'huball', },
                                 {'nick': 'matzg', },
                                 {'nick': 'tomashj291', },
                                 {'nick': 'a4tech', },
                                ]
                # present alphabetically, the order does not mean validity
                sortedList = sorted(developersTab, key=lambda k: k['nick'].upper())
                for item in sortedList:
                    TextMSG += "\n\t- {0}, ".format(item['nick'])
                TextMSG = TextMSG[:-2]
                TextMSG += "\n\tand others\n"
                self.session.open(MessageBox, TextMSG, type=MessageBox.TYPE_INFO)
            elif ret[1] == "IPTVDM":
                self.runIPTVDM()
            elif ret[1] == "HostConfig":
                self.runConfigHostIfAllowed()
            elif ret[1] == "SetActiveMoviePlayer":
                options = []
                options.append(IPTVChoiceBoxItem(_("Auto selection based on the settings"), "", {}))
                player = self.getMoviePlayer(True, False)
                printDBG("SetActiveMoviePlayer [%r]" % dir(player))
                options.append(IPTVChoiceBoxItem(_("[%s] with buffering") % player.getText(), "", {'buffering': True, 'player': player}))
                player = self.getMoviePlayer(True, True)
                options.append(IPTVChoiceBoxItem(_("[%s] with buffering") % player.getText(), "", {'buffering': True, 'player': player}))
                player = self.getMoviePlayer(False, False)
                options.append(IPTVChoiceBoxItem(_("[%s] without buffering") % player.getText(), "", {'buffering': False, 'player': player}))
                player = self.getMoviePlayer(False, True)
                options.append(IPTVChoiceBoxItem(_("[%s] without buffering") % player.getText(), "", {'buffering': False, 'player': player}))

                currIdx = -1
                for idx in range(len(options)):
                    try:
                        if options[idx].privateData.get('buffering', None) == self.activePlayer.activePlayer.get('buffering', None) and \
                           options[idx].privateData.get('player', CFakeMoviePlayerOption('', '')).value == \
                           self.activePlayer.activePlayer.get('player', CFakeMoviePlayerOption('', '')).value:
                            currIdx = idx
                    except Exception:
                        printExc()
                    if idx == currIdx:
                        options[idx].type = IPTVChoiceBoxItem.TYPE_ON
                    else:
                        options[idx].type = IPTVChoiceBoxItem.TYPE_OFF

                if self.getSkinResolutionType() == 'hd':
                    width = 900
                elif self.getSkinResolutionType() == 'hd_ready':
                    width = 600
                else:
                    width = 400

                self.session.openWithCallback(self.setActiveMoviePlayer, IPTVChoiceBoxWidget, {'width': width, 'height': 250, 'current_idx': currIdx, 'title': _("Select movie player"), 'options': options})
            elif ret[1] == 'ADD_FAV':
                currSelIndex = self.canByAddedToFavourites()[0]
                self.requestListFromHost('ForFavItem', currSelIndex, '')
            elif ret[1] == 'EDIT_FAV':
                self.session.openWithCallback(self.editFavouritesCallback, IPTVFavouritesMainWidget)
            elif ret[1] == 'DELETE_FAV':
                self.session.openWithCallback(self.deleteFavouriteItem, MessageBox, _('Definitely remove from favourites?'), type=MessageBox.TYPE_YESNO, timeout=10)
            elif ret[1] == 'ADD_USER_LINK':
                try:
                    currSelIndex = self.getSelIndex()
                    if currSelIndex > -1 and hasattr(self.host, 'addToUserLinks'):
                        self.host.addToUserLinks(self.session, currSelIndex)
                except Exception:
                    printExc()
            elif ret[1] == 'EDIT_USER_LINKS':
                try:
                    if hasattr(self.host, 'editUserLinks'):
                        self.host.editUserLinks(self.session)
                except Exception:
                    printExc()
            elif ret[1] == 'RandomizePlayableItems':
                self.randomizePlayableItems()
            elif ret[1] == 'ReversePlayableItems':
                self.reversePlayableItems()
            elif ret[1] == 'EditSearchHistory':
                try:
                    historyFile = self.host.host.history.PATH_FILE
                except Exception:
                    printExc()
                    historyFile = ''
                if historyFile:
                    self.session.open(SearchHistoryEditor, historyFile=historyFile, reverseForDisplay=True, reverseForWrite=True)
                else:
                    self.session.open(MessageBox, _('Search history is not available for this host.'), type=MessageBox.TYPE_ERROR, timeout=5)
            elif ret[1] == 'CLOSE':
                self.close()
            elif ret[1].startswith('HostAction_'):
                try:
                    idx = int(ret[1].split('_', 1)[1])
                    if idx >= 0 and idx < len(self.hostActions):
                        self.requestListFromHost('PerformCustomAction', -1, self.hostActions[idx][1])
                except Exception:
                    printExc()

    def deleteFavouriteItem(self, confirmed=False):
        printDBG("E2iPlayerWidget.deleteFavouriteItem")
        if confirmed is False:
            return

        if self.visible and not self.isInWorkThread() and 'favourites' == self.hostName:
            currSelIndex = self.getSelIndex()
            if currSelIndex < 0:
                return

            groupId = self.favouritesCurrentGroupId
            printDBG("deleteFavouriteItem groupId[%s] currSelIndex[%d]" % (groupId, currSelIndex))

            try:
                helper = IPTVFavourites(GetFavouritesDir())
                if not helper.load():
                    self.session.open(MessageBox, _('Error loading favourites.'), type=MessageBox.TYPE_ERROR, timeout=5)
                    return

                groups = helper.getGroups()

                def _norm(txt):
                    try:
                        txt = str(txt).strip().lower()
                    except Exception:
                        return ''
                    txt = txt.replace('_', ' ')
                    txt = ' '.join(txt.split())
                    return txt

                if not groupId:
                    selItem = self.getSelItem()
                    selTitle = ''
                    try:
                        selTitle = selItem.name
                    except Exception:
                        printExc()

                    groupIdx = -1
                    for idx in range(len(groups)):
                        group = groups[idx]
                        if not isinstance(group, dict):
                            continue
                        if group.get('title', '') == selTitle or _norm(group.get('title', '')) == _norm(selTitle):
                            groupId = group.get('group_id', '')
                            groupIdx = idx
                            break

                    if not groupId or groupIdx < 0:
                        self.session.open(MessageBox, _('Favourite group not found.'), type=MessageBox.TYPE_ERROR, timeout=5)
                        return

                    if not helper.delGroup(groupId):
                        self.session.open(MessageBox, helper.getLastError(), type=MessageBox.TYPE_ERROR, timeout=5)
                        return

                    if not helper.save():
                        self.session.open(MessageBox, _('Error saving favourites.'), type=MessageBox.TYPE_ERROR, timeout=5)
                        return

                    # NEU: internen Helper des aktiven Host-Objekts (Favourites in hostfavourites.py)
                    # ebenfalls neu laden, sonst zeigt er nach dem Verlassen/Wiederbetreten des
                    # Screens (oder bei verschachtelter Navigation) noch den alten Zustand an
                    try:
                        if hasattr(self.host, 'host') and hasattr(self.host.host, 'helper'):
                            self.host.host.helper.load()
                    except Exception:
                        printExc()

                    del self.currList[currSelIndex]
                    self["list"].setList([(x,) for x in self.currList])

                    if len(self.currList) <= currSelIndex:
                        currSelIndex = len(self.currList) - 1
                    if currSelIndex >= 0:
                        self["list"].moveToIndex(currSelIndex)

                    self.changeBottomPanel()
                    self.updateDownloadButton()
                    return

                realGroupId = ''
                for group in groups:
                    if not isinstance(group, dict):
                        continue

                    tmpGroupId = group.get('group_id', '')
                    tmpTitle = group.get('title', '')

                    if tmpGroupId == groupId:
                        realGroupId = tmpGroupId
                        break
                    if tmpTitle == groupId:
                        realGroupId = tmpGroupId
                        break
                    if _norm(tmpTitle) == _norm(groupId):
                        realGroupId = tmpGroupId
                        break
                    if _norm(tmpGroupId) == _norm(groupId):
                        realGroupId = tmpGroupId
                        break

                if not realGroupId:
                    self.session.open(MessageBox, _('Favourite group not found.'), type=MessageBox.TYPE_ERROR, timeout=5)
                    return

                sts, groupItems = helper.getGroupItems(realGroupId)
                if not sts:
                    self.session.open(MessageBox, _('Favourite group not found.'), type=MessageBox.TYPE_ERROR, timeout=5)
                    return

                # the row position is not the storage position once the group is shown sorted or
                # carries the virtual "newest videos" row - ask the host which stored favourite it is
                storageIdx = currSelIndex
                favHost = getattr(self.host, 'host', None)
                if hasattr(favHost, 'getGroupItemIdx'):
                    storageIdx = favHost.getGroupItemIdx(currSelIndex)
                if storageIdx < 0 or storageIdx >= len(groupItems):
                    self.session.open(MessageBox, _('Favourite item not found.'), type=MessageBox.TYPE_ERROR, timeout=5)
                    return

                helper.delGroupItem(storageIdx, realGroupId)

                if not helper.save():
                    self.session.open(MessageBox, _('Error saving favourites.'), type=MessageBox.TYPE_ERROR, timeout=5)
                    return

                # NEU: siehe Kommentar oben - Host-Helper-Zustand synchron zur Datei halten
                try:
                    if hasattr(self.host, 'host') and hasattr(self.host.host, 'helper'):
                        self.host.host.helper.load()
                except Exception:
                    printExc()

                # keep the host's raw rows (row position + storage position) in step with the display list
                if hasattr(favHost, 'onGroupItemDeleted'):
                    favHost.onGroupItemDeleted(currSelIndex, storageIdx)

                del self.currList[currSelIndex]
                self["list"].setList([(x,) for x in self.currList])

                if len(self.currList) <= currSelIndex:
                    currSelIndex = len(self.currList) - 1
                if currSelIndex >= 0:
                    self["list"].moveToIndex(currSelIndex)

                self.changeBottomPanel()
                self.updateDownloadButton()
            except Exception:
                printExc()
                self.session.open(MessageBox, _('Error deleting favourite item.'), type=MessageBox.TYPE_ERROR, timeout=5)

    def editFavouritesCallback(self, ret=False):
        if ret and 'favourites' == self.hostName:  # we must reload host
            self.loadHost()

    def setActiveMoviePlayer(self, ret):
        if not isinstance(ret, IPTVChoiceBoxItem):
            return
        self.activePlayer.set(ret.privateData)

    def runIPTVDM(self, callback=None):
        global gDownloadManager
        if None is not gDownloadManager:
            from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdmui import IPTVDMWidget
            if None is callback:
                self.session.open(IPTVDMWidget, gDownloadManager)
            else:
                self.session.openWithCallback(callback, IPTVDMWidget, gDownloadManager)
        elif None is not callback:
            callback()
        return

    def displayIcon(self, ret=None, doDecodeCover=False):
        # check if displays icon is enabled in options
        if not config.plugins.iptvplayer.showcover.value or None is self.iconMenager:
            return

        selItem = self.getSelItem()
        # when ret is != None the method is called from IconMenager
        # and in this variable the url for icon which was downloaded
        # is returned
        # if icon for other than selected item has been downloaded
        # the displayed icon will not be changed
        if ret is not None and selItem is not None and ret != selItem.iconimage:
            return

        # Display icon
        if selItem and '' != selItem.iconimage and self.iconMenager:
            # check if we have this icon and get the path to this icon on disk
            iconPath = self.getCoverPath(selItem)
            printDBG('displayIcon -> getCoverPath: %s' % IconLogName(selItem.iconimage))
            if '' != iconPath and not self["cover"].checkDecodeNeeded(iconPath):
                self["cover"].show()
                return
            else:
                if doDecodeCover:
                    if -1 == self["cover"].decodeCover(iconPath, self.updateCover, "cover") \
                            and iconPath != Cover.getErrorCoverPath() and os_path.isfile(iconPath):
                        # the picture loader does not even start on it (AVIF, TIFF, JPEG2000, html, empty ...)
                        self.showCoverFailed(selItem.iconimage, iconPath)
                        return
                else:
                    self.decodeCoverTimer.start(self.decodeCoverTimer_interval, True)
        self["cover"].hide()

    def doStartCoverDecode(self):
        if self.decodeCoverTimer:
            self.displayIcon(None, doDecodeCover=True)

    def updateCover(self, retDict):
        # retDict - return dictionary  {Ident, Pixmap, FileName, Changed}
        printDBG('updateCover')
        if retDict:
            printDBG("updateCover retDict for Ident: %s " % retDict["Ident"])
            updateIcon = False
            if 'cover' == retDict["Ident"]:
                # check if we have icon for right item on list
                selItem = self.getSelItem()
                if selItem and '' != selItem.iconimage:
                    # check if we have this icon and get the path to this icon on disk
                    iconPath = self.getCoverPath(selItem)

                    if iconPath == retDict["FileName"] or (retDict["FileName"] == Cover.getErrorCoverPath()
                                                           and selItem.iconimage == self.localCoverErrorIcon):
                        # now we are sure that we have right icon
                        updateIcon = True
                        self.decodeCoverTimer_interval = 100
                    else:
                        self.decodeCoverTimer_interval = 1000
            else:
                updateIcon = True
            if updateIcon:
                if None is not retDict["Pixmap"]:
                    self[retDict["Ident"]].updatePixmap(retDict["Pixmap"], retDict["FileName"])
                    self[retDict["Ident"]].show()
                elif 'cover' == retDict["Ident"] and retDict["FileName"] != Cover.getErrorCoverPath():
                    # decoded, but the picture loader could not make a picture of it
                    self.showCoverFailed(self.getSelItem().iconimage, retDict["FileName"])
                else:
                    self[retDict["Ident"]].hide()
        else:
            printDBG("updateCover retDict empty")
    # end updateCover(self, retDict):

    def showCoverFailed(self, iconUrl, fileName):
        # the picture loader can't show the file: red X, and the log says what the file is
        info = "can not be shown, %s" % DescribeImageFile(fileName)
        if iconUrl.startswith('file://'):
            # a local picture is not downloaded (nothing to retry, nothing to remove from the cache)
            printDBG("updateCover local picture %s" % info)
            self.localCoverErrorIcon = iconUrl
        else:
            self.iconMenager.markIconFailed(iconUrl, info, True)
        ret = self["cover"].decodeErrorCover(self.updateCover, "cover")
        if -1 == ret:
            self["cover"].hide()
        elif ret is False:
            # the X is decoded already (the item before failed too) - there is no callback, just show it
            self["cover"].show()

    def getCoverPath(self, selItem):
        # the item's picture on disk; a picture that exists at the source but failed (download error, not a
        # picture, can't be decoded - IconMenager logs why) shows a red X. No picture at all stays empty.
        if self.iconMenager.isIconFailed(selItem.iconimage):
            return Cover.getErrorCoverPath()
        return self.iconMenager.getIconPathFromAAueue(selItem.iconimage)

    def updateLcdItem(self):
        # the summary of the top screen: only this screen's own, not the one of a screen above it
        try:
            if self.session.current_dialog is self and hasattr(self.session.summary, 'setItem'):
                selItem = self.getSelItem() if self.currList else None
                self.session.summary.setItem(StripColorCodes(getattr(selItem, 'name', '') or ''))
        except Exception:
            printExc()

    def changeBottomPanel(self):
        self.displayIcon()
        self.updateLcdItem()
        selItem = self.getSelItem()
        if selItem and selItem.description != '':
            data = selItem.description
            sData = data.replace('\n', '')
            sData = data.replace('[/br]', '\n')
            self["console"].setText(sData)
        else:
            self["console"].setText('')

    def onSelectionChanged(self):
        self.updateDownloadButton()
        self.changeBottomPanel()
        self._rememberHistorySelection()

    def back_pressed(self):
        if self.stopAutoPlaySequencer() and self.autoPlaySeqTimerValue:
            return
        try:
            if self.isInWorkThread():
                if self.workThread.kill():
                    self.workThread = None
                    self.setStatusTex(_("Operation aborted!"))
                    # a page CH- preset for a Jump that was cut off must not reach a later jump
                    iptvpaging.presetJumpPage(None)
                return
        except Exception:
            return
        if self.visible:
            if len(self.prevSelList) > 0:
                steps = self._levelBackSteps()
                for _step in range(steps):
                    self.nextSelIndex = self.prevSelList.pop()
                    self.categoryList.pop()
                if 'favourites' == self.hostName and len(self.categoryList) == 0:
                    self.favouritesCurrentGroupId = ''
                printDBG("back_pressed prev sel index %s, %d list(s) back" % (self.nextSelIndex, steps))
                self.requestListFromHost('Previous', -1, steps)
            else:
                # There is no prev categories, so exit
                # self.close()
                if self.group == None:
                    self.askUpdateAvailable(self.selectHost)
                else:
                    self.selectHostFromGroup()
        else:
            self.showWindow()
    # end back_pressed(self):

    def info_pressed(self):
        printDBG('info_pressed')
        if self.visible and not self.isInWorkThread():
            try:
                item = self.getSelItem()
            except Exception:
                printExc()
                item = None
            if None is not item and getattr(item, 'imageType', '') != iptvpaging.MENU_IMAGE_TYPE:
                self.stopAutoPlaySequencer()
                if self._itemNeedsPin(item):
                    # the article of a favourite comes from its (locked) host
                    AskHostPin(self.session, item.pinHost, self.info_pressed)
                    return
                self.currSelIndex = currSelIndex = self["list"].getCurrentIndex()
                self.requestListFromHost('ForArticleContent', currSelIndex)
    # end info_pressed(self):

    def isSearchHistoryList(self):
        """True only for the actual list of past search entries, not the
        Search category menu (which also contains one TYPE_SEARCH_HISTORY
        item - the link that navigates into that list)."""
        try:
            if not self.currList:
                return False

            hasHistoryEntry = False
            for item in self.currList:
                itemType = getattr(item, 'type', None)
                if itemType == CDisplayListItem.TYPE_SEARCH:
                    # the Search category menu always has exactly one such
                    # item; the actual history-entries list never does
                    return False
                if itemType == CDisplayListItem.TYPE_SEARCH_HISTORY:
                    hasHistoryEntry = True
            return hasHistoryEntry
        except Exception:
            printExc()

        return False

    def _rememberHistorySelection(self):
        # global (not per-host) memory of the last selected search-history
        # entry, restored by _restoreHistorySelection() in reloadList() so
        # reopening the history list lands back on it instead of index 0.
        # Skipped while a list is being (re)loaded, since moveToIndex() below
        # fires this same callback and would otherwise overwrite the value
        # we are about to restore with whatever index/name it lands on first.
        try:
            if not config.plugins.iptvplayer.rememberHistorySelection.value:
                return
            if self._isLoadingList or not self.isSearchHistoryList():
                return
            item = self.getSelItem()
            name = getattr(item, 'name', None) if item is not None else None
            if name:
                self._lastHistorySelection = name
        except Exception:
            printExc()

    def _restoreHistorySelection(self):
        # name-based, not index-based: new searches insert at the front of
        # the history list and shift every existing entry's index
        try:
            if not config.plugins.iptvplayer.rememberHistorySelection.value:
                return
            if not self.isSearchHistoryList():
                return
            wanted = self._lastHistorySelection
            if not wanted:
                return
            for idx, it in enumerate(self.currList):
                if getattr(it, 'name', None) == wanted:
                    self["list"].moveToIndex(idx)
                    break
        except Exception:
            printExc()

    def keyT9Jump(self, digit):
        # single global switch for the whole T9 letter-jump feature (this
        # method's search-history AND main-list branch alike, plus the
        # independent keyNumberJump() copies in iptvfavouriteswidgets.py and
        # searchhistoryeditor.py) - off restores plain keyT9_1/4/8 fallback
        # behaviour (ok_pressed1/4, startAutoPlaySequencer) everywhere
        if not config.plugins.iptvplayer.enableT9MainList.value:
            return False

        # search-history list: every digit press is consumed by the T9 jump
        # (always returns True), digits have no other meaning in this list
        if self.isSearchHistoryList():
            letter = self.t9HistoryInput.getKey(int(digit))
            if not letter:
                return True

            try:
                currentIdx = self['list'].getCurrentIndex()
                idx = findT9JumpIndex(len(self.currList), currentIdx, letter, lambda i: getattr(self.currList[i], 'name', ''))
                if idx >= 0:
                    self['list'].moveToIndex(idx)
                    printDBG('T9 history jump key[%s] letter[%s] index[%d]' % (digit, letter, idx))
                else:
                    printDBG('T9 history jump key[%s] letter[%s] no match' % (digit, letter))
            except Exception:
                printExc()

            return True

        # any other list (main menu, categories, series, favourites, ...):
        # only intercept the digit when it actually produced a jump, so
        # keyT9_1/4/8's secondary binding (ok_pressed1/4, startAutoPlaySequencer)
        # still fires normally when there is no match
        if not self.currList:
            return False

        try:
            letter = self.t9MainListInput.getKey(int(digit))
            if not letter:
                return True

            currentIdx = self['list'].getCurrentIndex()
            idx = findT9JumpIndex(len(self.currList), currentIdx, letter, lambda i: getattr(self.currList[i], 'name', ''))
            if idx >= 0:
                self['list'].moveToIndex(idx)
                printDBG('T9 main list jump key[%s] letter[%s] index[%d]' % (digit, letter, idx))
                return True
            printDBG('T9 main list jump key[%s] letter[%s] no match' % (digit, letter))
            return False
        except Exception:
            printExc()
            return False

    def keyT9_1(self):
        if not self.keyT9Jump('1'):
            self.ok_pressed1()

    def keyT9_2(self):
        if not self.keyT9Jump('2'):
            self.ok_pressed2()

    def keyT9_3(self):
        if not self.keyT9Jump('3'):
            self.ok_pressed3()

    def keyT9_4(self):
        if not self.keyT9Jump('4'):
            self.ok_pressed4()

    def keyT9_5(self):
        self.keyT9Jump('5')

    def keyT9_6(self):
        self.keyT9Jump('6')

    def keyT9_7(self):
        self.keyT9Jump('7')

    def keyT9_8(self):
        if not self.keyT9Jump('8'):
            self.startAutoPlaySequencer()

    def keyT9_9(self):
        self.keyT9Jump('9')

    def ok_pressed0(self):
        self.activePlayer.set({})
        self.ok_pressed(useAlternativePlayer=False)

    def ok_pressed1(self):
        player = self.getMoviePlayer(True, False)
        self.activePlayer.set({'buffering': True, 'player': player})
        self.ok_pressed(useAlternativePlayer=True)

    def ok_pressed2(self):
        player = self.getMoviePlayer(True, True)
        self.activePlayer.set({'buffering': True, 'player': player})
        self.ok_pressed(useAlternativePlayer=True)

    def ok_pressed3(self):
        player = self.getMoviePlayer(False, False)
        self.activePlayer.set({'buffering': False, 'player': player})
        self.ok_pressed(useAlternativePlayer=False)

    def ok_pressed4(self):
        player = self.getMoviePlayer(False, True)
        self.activePlayer.set({'buffering': False, 'player': player})
        self.ok_pressed(useAlternativePlayer=True)

    def ok_pressed(self, eventFrom='remote', useAlternativePlayer=False):
        self.useAlternativePlayer = useAlternativePlayer
        if eventFrom != 'green':
            self.recorderMode = False

        # 'zap': the next / previous picture from the picture player (zapToPicture) - a running sequencer goes on from it
        if eventFrom not in ('sequencer', 'zap'):
            self.stopAutoPlaySequencer()

        if self.visible or eventFrom in ('sequencer', 'zap'):
            sel = None
            try:
                if len(self.currList) > 0 and (not self["list"].getVisible() and eventFrom not in ('sequencer', 'zap')):
                    printDBG("ok_pressed -> ignored /\\")
                    return
            except Exception:
                printExc()

            try:
                sel = self["list"].l.getCurrentSelection()[0]
            except Exception:
                printExc()
                self.getRefreshedCurrList()
                return
            if sel is None:
                printDBG("ok_pressed sel is None")
                self.stopAutoPlaySequencer()
                self.getInitialList()
                return
            elif len(self.currList) <= 0:
                printDBG("ok_pressed list is empty")
                self.stopAutoPlaySequencer()
                self.getRefreshedCurrList()
                return
            else:
                printDBG("ok_pressed selected item: %s" % (sel.name))

                item = self.getSelItem()
                self.currItem = item
                if getattr(item, 'imageType', '') == iptvpaging.MENU_IMAGE_TYPE:
                    # "Main menu" row of a paged list: OK does what EXIT does, back to the list its first page was opened
                    # from - not on the host's first list (EXIT would leave the host) and not for the other OK keys
                    if 'remote' == eventFrom and self.prevSelList:
                        self.back_pressed()
                    return

                # Get current selection
                currSelIndex = self["list"].getCurrentIndex()
                # remember only prev categories
                if item.type in [CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_AUDIO, CDisplayListItem.TYPE_PICTURE, CDisplayListItem.TYPE_DATA]:
                    if self._itemNeedsPin(item):
                        # the sequencer skips such items, so only OK/GREEN get here
                        AskHostPin(self.session, item.pinHost, boundFunction(self.ok_pressed, eventFrom, useAlternativePlayer))
                        return
                    if CDisplayListItem.TYPE_AUDIO == item.type:
                        self.bufferSize = config.plugins.iptvplayer.requestedAudioBuffSize.value * 1024
                    else:
                        self.bufferSize = config.plugins.iptvplayer.requestedBuffSize.value * 1024 * 1024
                    # check if separete host request is needed to get links to VIDEO
                    if item.urlSeparateRequest == 1:
                        printDBG("ok_pressed selected TYPE_VIDEO.urlSeparateRequest")
                        self.requestListFromHost('ForVideoLinks', currSelIndex)
                    else:
                        printDBG("ok_pressed selected TYPE_VIDEO.selectLinkForCurrVideo")
                        self.selectLinkForCurrVideo()
                elif item.type == CDisplayListItem.TYPE_SEARCH_HISTORY_DELETE:
                    printDBG("ok_pressed selected TYPE_SEARCH_HISTORY_DELETE")
                    self.host.host.delHistory(self.session)
                elif item.type == CDisplayListItem.TYPE_SEARCH_HISTORY_EDITOR:
                    printDBG("okpressed selected TYPE_SEARCH_HISTORY_EDITOR")
                    self.stopAutoPlaySequencer()
                    self.currSelIndex = currSelIndex
                    self.requestListFromHost('ForItem', currSelIndex, '')                    
                elif item.type in [CDisplayListItem.TYPE_CATEGORY, CDisplayListItem.TYPE_SEARCH_HISTORY, CDisplayListItem.TYPE_NEXT, CDisplayListItem.TYPE_JUMP, CDisplayListItem.TYPE_FIRST, CDisplayListItem.TYPE_PREVIOUS, CDisplayListItem.TYPE_LAST]:
                    printDBG("ok_pressed selected TYPE_CATEGORY")
                    self.stopAutoPlaySequencer()
                    self.currSelIndex = currSelIndex

                    if 'favourites' == self.hostName and len(self.categoryList) == 0:
                        try:
                            self.favouritesCurrentGroupId = ''
                            try:
                                groupTitle = item.name
                            except Exception:
                                groupTitle = ''

                            if groupTitle:
                                self.favouritesCurrentGroupId = groupTitle.strip().lower()

                            printDBG("ok_pressed favouritesCurrentGroupId[%s]" % self.favouritesCurrentGroupId)
                        except Exception:
                            printExc()

                    if self._itemNeedsPin(item):
                        AskHostPin(self.session, item.pinHost, boundFunction(self.requestListFromHost, 'ForItem', currSelIndex, ''))
                    elif getattr(item, 'pinHost', ''):
                        # favourite of an unlocked host
                        self.requestListFromHost('ForItem', currSelIndex, '')
                    elif item.pinLocked:
                        from Plugins.Extensions.IPTVPlayer.components.iptvpin import IPTVPinWidget
                        self.session.openWithCallback(boundFunction(self.checkDirPin, self.requestListFromHost, 'ForItem', currSelIndex, '', item.pinCode), IPTVPinWidget, title=_("Enter pin"))
                    else:
                        self.requestListFromHost('ForItem', currSelIndex, '')
                elif item.type == CDisplayListItem.TYPE_MORE:
                    printDBG("ok_pressed selected TYPE_MORE")
                    self.currSelIndex = currSelIndex
                    self.requestListFromHost('ForMore', currSelIndex, '')
                elif item.type == CDisplayListItem.TYPE_ARTICLE:
                    printDBG("ok_pressed selected TYPE_ARTICLE")
                    self.info_pressed()
                elif item.type == CDisplayListItem.TYPE_SEARCH:
                    printDBG("ok_pressed selected TYPE_SEARCH")
                    self.stopAutoPlaySequencer()
                    self.currSelIndex = currSelIndex
                    self.startSearchProcedure(item.possibleTypesOfSearch)
        else:
            self.showWindow()
    #end ok_pressed(self):

    def _pagerIndex(self, kind):
        # index of the list's pager entry of this kind (-1 when there is none) - the generic hosts use the
        # item type, hostxxx a TYPE_CATEGORY entry with the imageType (PagerKind); "Next page" is the last one
        indexes = [idx for idx, item in enumerate(self.currList) if PagerKind(item) == kind]
        if not indexes:
            return -1
        return indexes[-1] if kind == CDisplayListItem.TYPE_NEXT else indexes[0]

    def _canPage(self):
        # the list is shown - not while a list is loading (spinner) or the window is hidden
        if not self.visible or self.isInWorkThread():
            return False
        try:
            return not (self.currList and not self["list"].getVisible())
        except Exception:
            printExc()
            return False

    def _previousPageStep(self):
        # how CH- goes one page back, to the page number before this one: ('history', -1) back to the page this
        # one was paged to with "Next page" (or any page step that came from the page before), ('item', idx) the
        # list's own "Previous page" entry, ('jump', idx) after a jump (78 -> page 77, not back to the page the
        # jump came from) the list's Jump row with the page before preset; ('history', -1) when the page number is
        # unknown; (None, -1) on page 1 and when the list was not paged at all - EXIT goes a level up
        kind = getattr(self.categoryList[-1], 'pagerKind', '') if self.categoryList and self.prevSelList else ''
        if kind == CDisplayListItem.TYPE_NEXT:
            return 'history', -1
        idx = self._pagerIndex(CDisplayListItem.TYPE_PREVIOUS)
        if -1 < idx:
            return 'item', idx
        if not kind:
            return None, -1
        page = getattr(self.categoryList[-1], 'page', None)
        if not isinstance(page, int):
            return 'history', -1
        if page <= 1:
            return None, -1
        previousPage = getattr(self.categoryList[-2], 'page', None) if 1 < len(self.categoryList) else None
        idx = self._pagerIndex(CDisplayListItem.TYPE_JUMP)
        if previousPage == page - 1 or idx < 0:
            return 'history', -1
        return 'jump', idx

    def _levelBackSteps(self):
        # EXIT goes a whole list level back: over every page the list was paged to (next page, jump, first page,
        # CH+ / CH-) to the list its first page was opened from - CH- is the key for one page back
        steps = 1
        while steps < min(len(self.categoryList), len(self.prevSelList)) and getattr(self.categoryList[-steps], 'pagerKind', ''):
            steps += 1
        return steps

    def _getPrevLists(self, steps):
        # work thread: the host goes back several of its list levels (its cached lists, no page request). Not
        # killable meanwhile, the widget has popped all levels already; a step that fails (the host's stack ended
        # earlier) keeps the list of the last good one
        asynccall.SetThreadKillable(False)
        try:
            ret = None
            for step in range(steps):
                stepRet = self.host.getPrevList()
                if stepRet.status != RetHost.OK:
                    printDBG("_getPrevLists: the host went back %d of %d lists" % (step, steps))
                    return ret if ret is not None else stepRet
                ret = stepRet
            return ret
        finally:
            asynccall.SetThreadKillable(True)

    def _openPagerItem(self, idx):
        # opens a pager entry like OK on its row
        item = self.currList[idx]
        self.currItem = item
        self.currSelIndex = idx
        if self._itemNeedsPin(item):
            AskHostPin(self.session, item.pinHost, boundFunction(self.requestListFromHost, 'ForItem', idx, ''))
        else:
            self.requestListFromHost('ForItem', idx, '')

    def pageup_pressed(self):
        # CH+: next page
        self.stopAutoPlaySequencer()
        if self._canPage():
            idx = self._pagerIndex(CDisplayListItem.TYPE_NEXT)
            if -1 < idx:
                self._openPagerItem(idx)

    def pagedown_pressed(self):
        # CH-: one page back
        self.stopAutoPlaySequencer()
        if not self._canPage():
            return
        step, idx = self._previousPageStep()
        if step == 'history':
            self.prevSelList.pop()
            self.categoryList.pop()
            self.nextSelIndex = 0
            printDBG("pagedown_pressed -> previous page")
            self.requestListFromHost('Previous')
        elif step == 'item':
            self._openPagerItem(idx)
        elif step == 'jump':
            page = self.categoryList[-1].page - 1
            printDBG("pagedown_pressed -> jump to page %d" % page)
            iptvpaging.presetJumpPage(page)
            self._openPagerItem(idx)

    @staticmethod
    def _itemNeedsPin(item):
        # a favourite of a PIN protected host that was not unlocked yet in this E2iPlayer session
        pinHost = getattr(item, 'pinHost', '')
        return bool(pinHost) and HostNeedsPin(pinHost)

    def checkDirPin(self, callbackFun, arg1, arg2, arg3, pinCode, pin=None):
        if pin is not None:
            if 4 != len(pinCode):
                pinCode = config.plugins.iptvplayer.pin.value  # use default pin code if custom has wrong length
            if pin == pinCode:
                callbackFun(arg1, arg2, arg3)
            else:
                self.session.open(MessageBox, _("Pin incorrect!"), type=MessageBox.TYPE_INFO, timeout=5)

    def leaveArticleView(self, answer=None):
        printDBG("leaveArticleView answer[%r]" % (answer,))
        if answer == 'trailer':
            try:
                self.startTrailer()
            except Exception:
                printExc()

    ###################################################
    # trailer of the selected row (components/iptvtrailer.py): MENU -> "Trailer", blue key of the INFO page
    ###################################################
    def _rawRow(self, item):
        # the host's own item dict of a row, None if unknown; in the favourites the dict of the favourite's own host
        try:
            idx = item.itemIdx
            if 'favourites' == self.hostName:
                favHost = self.host.host
                if not favHost.isQuestMode():
                    params = favHost.currList[idx] if 0 <= idx < len(favHost.currList) else {}
                    return params.get('yt_item') or params.get('fav_item')
                guest = favHost.getCurrentGuestHost()
                getRaw = getattr(guest, '_getRawRow', None)
                if callable(getRaw):
                    return getRaw(idx)
                rows = getattr(guest, 'currList', None) or []
                return rows[idx] if 0 <= idx < len(rows) else None
            return self.host._getRawRow(idx)
        except Exception:
            printExc()
            return None

    def _rowHostName(self, item):
        # the host a row comes from: in the favourites the favourite's own host
        if 'favourites' != self.hostName:
            return self.hostName
        try:
            favHost = self.host.host
            if favHost.isQuestMode():
                return favHost.getCurrentGuestHostName()
            return favHost.currList[item.itemIdx].get('host', '')
        except Exception:
            return ''

    def canShowTrailer(self, item=None):
        # films and series: a video row or a folder that can go into the favourites; no live stream (TV channel,
        # radio) and no row that cannot be a favourite (a match, a clip). A folder must look like a title: the
        # host's meta fields (libs/moviemeta) or a picture of its own in the host's row (the list row gets the host
        # logo when it has none) - a list folder like "Trending Movie" or "Action" can be a favourite too, but has
        # neither
        item = self.getSelItem() if item is None else item
        if not isinstance(item, CDisplayListItem) or self.hostName in ('xxx', 'youtube') or self._rowHostName(item) in ('xxx', 'youtube'):
            return False
        if item.type not in (CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_CATEGORY) or not item.isGoodForFavourites:
            return False
        rawItem = self._rawRow(item)
        rawItem = rawItem if isinstance(rawItem, dict) else {}
        if rawItem.get('live') or rawItem.get('is_live'):
            return False
        if item.type == CDisplayListItem.TYPE_CATEGORY:
            return bool(rawItem.get('meta_type') or rawItem.get('meta_title') or rawItem.get('icon'))
        return True

    def _getRowsHostName(self):
        # the host the rows of the current list belong to: another one than the open host in a result of hostgroupsearch
        getName = getattr(self.host, 'getGuestHostName', None)
        return (getName() if callable(getName) else '') or self.hostName

    def startTrailer(self, download=False):
        item = self.getSelItem()
        if not self.canShowTrailer(item):
            return
        if self.trailer is None:
            from Plugins.Extensions.IPTVPlayer.components.iptvtrailer import IPTVTrailer
            self.trailer = IPTVTrailer(self)
        self.stopAutoPlaySequencer()
        downloadInfo = None
        if download:
            # MENU -> "Trailer (Download)": "<title of the row> - Trailer" next to the film a download of the row
            # gets, with the row's picture as its own .jpg (not the film's: the names differ)
            iconUrl = ensure_str(item.iconimage or '')
            if not iconUrl.startswith('http'):
                iconUrl = ''
            try:
                if iconUrl and iconUrl == self.host.getDefaulIcon({}):
                    iconUrl = ''
            except Exception:
                pass
            downloadInfo = {'file': self._cleanFileTitle('%s - %s' % (ensure_str(item.name), _("Trailer"))), 'poster': iconUrl}
        self.trailer.start(item.name, self._rawRow(item), self._trailerCoverPath(item), downloadInfo)

    def _cleanFileTitle(self, title):
        # the title of a list row as (part of) a file name, the same characters as a download of the row
        for char in '/:*?"<>|':
            title = title.replace(char, '-')
        return title

    def downloadTrailer(self, urls, hit, download):
        # the trailer to the download manager like a download of a row (iptvtrailer: MENU -> "Trailer (Download)").
        # urls: the resolver's links, best first - the first the download manager can load (YouTube's merge:// too)
        if gDownloadManager is None:
            self.session.open(MessageBox, _("File can not be downloaded. Download manager is not available."), type=MessageBox.TYPE_ERROR, timeout=10)
            return
        url = None
        for candidate in urls:
            candidate = urlparser.decorateUrl(candidate)
            if IsUrlDownloadable(candidate):
                url = candidate
                break
        if url is None:
            self.session.open(MessageBox, _("File can not be downloaded. Protocol [%s] is unsupported") % urlparser.decorateUrl(urls[0]).meta.get('iptv_proto', ''), type=MessageBox.TYPE_INFO, timeout=10)
            return
        downloadingPath = config.plugins.iptvplayer.NaszaSciezka.value
        if not os_path.exists(downloadingPath):
            iptvtools_mkdirs(downloadingPath)
        if not os_path.isdir(downloadingPath):
            self.session.open(MessageBox, '\n'.join([_("Directory \"%s\" does not exists.") % downloadingPath,
                                                    _("Please set valid %s in the %s configuration.") % (_("downloads location"), 'E2iPlayer')]), type=MessageBox.TYPE_INFO, timeout=10)
            return
        try:
            # sidecar .jpg / .txt (setting): the film's picture of the row, else the trailer's own; the text of the
            # trailer (YouTube's description)
            from Plugins.Extensions.IPTVPlayer.libs import urlmetahelper
            from Plugins.Extensions.IPTVPlayer.components.iptvconfigmenu import IsSidecarEnabled
            sidecar = urlmetahelper.sidecarFromUrlMeta(url)
            sidecar = urlmetahelper.mergeSidecar(sidecar, enabled=IsSidecarEnabled(),
                                                 img=download.get('poster') or sidecar.get('img') or hit.get('icon', ''))
            url = urlmetahelper.setUrlSidecar(url, sidecar)
            # the file is named after the film: without the YouTube channel the merge download would put in front
            meta = urlmetahelper.getUrlMeta(url)
            if meta.pop('e2i_channel_name', None):
                url = urlmetahelper.setUrlMeta(url, meta)
        except Exception:
            printExc()
        title = download.get('file') or self._cleanFileTitle(ensure_str(hit.get('title', '') or _("Trailer")))
        fullFilePath = downloadingPath + '/' + title + self.getFileExt(url, CDisplayListItem.TYPE_VIDEO)
        printDBG("E2iPlayerWidget.downloadTrailer [%s] -> [%s]" % (hit.get('video_id', ''), fullFilePath))
        if not gDownloadManager.addToDQueue(DMItem(url, fullFilePath)):
            self.session.open(MessageBox, _("File [%s] is already in the downloading queue.") % title, type=MessageBox.TYPE_INFO, timeout=10)
        elif config.plugins.iptvplayer.IPTVDMShowAfterAdd.value:
            self.runIPTVDM()
        else:
            self.session.open(MessageBox, _("File [%s] was added to downloading queue.") % title, type=MessageBox.TYPE_INFO, timeout=10)

    def _trailerCoverPath(self, item):
        # the local file of the row's cover for the trailer's player (colour LCD); '' when it is not loaded, failed
        # or only the host's default picture - IPTVTrailer then loads the trailer's YouTube picture
        try:
            iconUrl = item.iconimage
            if not iconUrl or not self.iconMenager or self.iconMenager.isIconFailed(iconUrl):
                return ''
            try:
                if iconUrl == self.host.getDefaulIcon({}):
                    return ''
            except Exception:
                pass
            return self.iconMenager.getIconPathFromAAueue(iconUrl) or ''
        except Exception:
            printExc()
        return ''

    def playTrailer(self, urls, title, coverPath=''):
        # coverPath: the film's cover or the trailer's YouTube picture (colour LCD of the player)
        # like playVideo() without buffering, the watched / started marks and CH+/CH- zapping. urls: the links of the
        # resolver, best first; only exteplayer3 plays YouTube's separate audio / video (merge://) directly, the
        # other players get the first link with both in one stream
        player = self.getMoviePlayer(False, self.useAlternativePlayer)
        url = urls[0]
        if player.value != 'exteplayer':
            url = next((u for u in urls if not u.startswith('merge://')), url)
        url = urlparser.decorateUrl(url)
        self.prevVideoMode = GetE2VideoMode()
        printDBG("E2iPlayerWidget.playTrailer player[%s] title[%s]" % (player.value, title))
        self.session.nav.stopService()
        if "mini" == player.value:
            self.session.openWithCallback(self.leaveTrailerPlayer, IPTVMiniMoviePlayer, url, title)
        elif "standard" == player.value:
            self.session.openWithCallback(self.leaveTrailerPlayer, IPTVStandardMoviePlayer, url, title)
        else:
            params = {'defaul_videomode': self.prevVideoMode, 'host_name': self.hostName, 'cover_path': coverPath or '',
                      'external_sub_tracks': url.meta.get('external_sub_tracks', []), 'iptv_refresh_cmd': url.meta.get('iptv_refresh_cmd', '')}
            playerVal = 'eplayer'
            if "extgstplayer" == player.value:
                playerVal = 'gstplayer'
                params.update({'download-buffer-path': '', 'ring-buffer-max-size': 0})
                if 'sh4' == config.plugins.iptvplayer.plarform.value:
                    # the default buffer of gstplayer, as in playVideo (small amount of RAM)
                    params.update({'buffer-duration': -1, 'buffer-size': 0})
                else:
                    params.update({'buffer-duration': 18000, 'buffer-size': 10240})  # 300 min, 10 MB
            self.session.openWithCallback(self.leaveTrailerPlayer, IPTVExtMoviePlayer, url, title, None, playerVal, params)

    def leaveTrailerPlayer(self, *args, **kwargs):
        videoMode = GetE2VideoMode()
        if None not in [self.prevVideoMode, videoMode] and self.prevVideoMode != videoMode:
            SetE2VideoMode(self.prevVideoMode)
        if not config.plugins.iptvplayer.disable_live.value:
            self.session.nav.playService(self.currentService)

    def showArticleContent(self, ret):
        printDBG("showArticleContent")
        self.setStatusTex("")
        self["list"].show()

        artItem = None
        if ret.status != RetHost.OK or 0 == len(ret.value):
            item = self.currList[self.currSelIndex]
            if len(item.description):
                artItem = ArticleContent(title=item.name, text=item.description, images=[{'title': 'Fot.', 'url': item.iconimage}])  # richDescParams={"alternate_title":"***alternate_title", "year":"year", "rating":"rating",  "duration":"duration",  "genre":"genre",  "director":"director",  "actors":"actors",  "awards":"awards"}
        else:
            artItem = ret.value[0]
        if None is not artItem:
            if len(artItem.images) and artItem.images[0]['url'].startswith('http'):
                self.session.openWithCallback(self.leaveArticleView, IPTVArticleRichVisualizer, artItem, {'buffering_path': config.plugins.iptvplayer.bufferingPath.value,
                                                                                                        'trailer': self.canShowTrailer()})
            else:
                self.session.openWithCallback(self.leaveArticleView, ArticleView, artItem, {'trailer': self.canShowTrailer()})

    def selectMainVideoLinks(self, ret):
        printDBG("selectMainVideoLinks")
        self.setStatusTex("")
        self["list"].show()

        # ToDo: check ret.status if not OK do something :P
        if ret.status != RetHost.OK:
            printDBG("++++++++++++++++++++++ selectHostVideoLinksCallback ret.status = %s" % ret.status)
        else:
            # update links in List
            currSelIndex = self.getSelIndex()
            if -1 == currSelIndex:
                return
            self.currList[currSelIndex].urlItems = ret.value
        self.selectLinkForCurrVideo()
    # end selectMainVideoLinks(self, ret):

    def selectResolvedVideoLinks(self, ret):
        printDBG("selectResolvedVideoLinks")
        self.setStatusTex("")
        self["list"].show()
        linkList = []
        if ret.status == RetHost.OK and isinstance(ret.value, list):
            for item in ret.value:
                if isinstance(item, CUrlItem):
                    item.urlNeedsResolve = 0  # protection from recursion
                    linkList.append(item)
                elif isinstance(item, basestring):
                    linkList.append(CUrlItem(item, item, 0))
                else:
                    printExc("selectResolvedVideoLinks: wrong resolved url type!")
        else:
            printExc()

        resolvingLink = self._resolvingLinkItem
        self._resolvingLinkItem = None
        # only reopen the picker on failure when there was genuinely a choice of
        # several mirrors to begin with - for a single mirror (or the non-interactive
        # autoplay sequencer, which always auto-picks the first one) reopening would
        # just re-select and re-resolve the very same failing link again
        if (0 == len(linkList) and resolvingLink is not None and self._currentLinkOptions is not None and
                len(self._currentLinkOptions) > 1 and not self.autoPlaySeqStarted):
            # resolving this particular mirror failed - mark it, tell the user, then
            # reopen the full mirror list (instead of dead-ending on "no valid links")
            # so they can see it highlighted and try another one
            resolvingLink.failed = True
            message = _("No valid links available.")
            lastErrorMsg = GetIPTVPlayerLastHostError()
            if '' != lastErrorMsg:
                message += "\n" + lastHostErrorText(lastErrorMsg)
            self.session.openWithCallback(self._reopenLinkPickerAfterFailure, MessageBox, message, type=MessageBox.TYPE_INFO, timeout=10)
            return
        self.selectLinkForCurrVideo(linkList)

    def _reopenLinkPickerAfterFailure(self, ret=None):
        self.selectLinkForCurrVideo(self._currentLinkOptions)

    def getSelIndex(self):
        currSelIndex = self["list"].getCurrentIndex()
        if len(self.currList) > currSelIndex:
            return currSelIndex
        return -1

    def getSelItem(self):
        currSelIndex = self["list"].getCurrentIndex()
        if len(self.currList) <= currSelIndex:
            printDBG("ERROR: getSelItem there is no item with index: %d, listOfItems.len: %d" % (currSelIndex, len(self.currList)))
            return None
        return self.currList[currSelIndex]

    def getSelectedItem(self):
        sel = None
        try:
            sel = self["list"].l.getCurrentSelection()[0]
        except Exception:
            return None
        return sel

    def onStart(self):
        self.onShow.remove(self.onStart)
        #self.onLayoutFinish.remove(self.onStart)
        self.setTitle('E2iPlayer ' + GetIPTVPlayerVerstion())
        # exteplayer3's capabilities (EPLAYER3_EXTENDED) in the background, before the first playback asks for them
        WarmExtePlayer3Info()
        self.loadSpinner()
        self.hideSpinner()
        self.checkBlacklistedImage()
        if getInstalledModScript():
            self.askReplaceMod()
        else:
            self.askUpdateAvailable(self.selectHost)

    def askReplaceMod(self):
        # after the update from a mod package its old files are still there (isModKeepScript): offered once, after "No"
        # the next update replaces them
        message = _('Files of a modified E2iPlayer version are still installed. Reinstall E2iPlayer now to replace them?\nThe settings and hostxxx are kept.')
        self.session.openWithCallback(self.answerReplaceMod, MessageBox, text=message, type=MessageBox.TYPE_YESNO)

    def answerReplaceMod(self, ret):
        if ret:
            self.session.openWithCallback(self.selectHost, IPTVUpdateWindow, UpdateMainAppImpl(self.session, allowTheSameVersion=True))
        else:
            rm(getInstalledModScript())
            self.askUpdateAvailable(self.selectHost)

    def __requestCheckUpdate(self):
        # the version.py of the GitHub repository the update window installs from (normal and opkg installs);
        # the old lastversion.php servers are gone or frozen at 2020
        lastVerUrl = "https://raw.githubusercontent.com/%s/master/IPTVPlayer/version.py" % GITHUB_UPDATE_REPO
        if config.plugins.iptvplayer.autoCheckForUpdate.value:
            self.checkUpdateTimer.start(self.checkUpdateTimer_interval, True)
            if IsExecutable(DMHelper.GET_WGET_PATH()):
                cmd = '%s --no-check-certificate "%s" -O - 2> /dev/null ' % (DMHelper.GET_WGET_PATH(), lastVerUrl)
                if None != self.checkUpdateConsole:
                    self.checkUpdateConsole.terminate()
                printDBG("__requestCheckUpdate cmd[%r]" % cmd)
                self.checkUpdateConsole = iptv_system(cmd, self.__checkUpdateCmdFinished)

    def __checkUpdateCmdFinished(self, status, lastversion):
        printDBG("__checkUpdateCmdFinished  status[%r] lastversion[%r]" % (status, lastversion))
        match = re.search(r'IPTV_VERSION\s?=\s?"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"', lastversion or '')
        lastversion = match.group(1) if match else ''
        if 0 == status and 50000000 < GetVersionNum(lastversion):
            self.lastPluginVersion = lastversion

    def askUpdateAvailable(self, NoUpdateCallback):
        printDBG(">> askUpdateAvailable")
        if config.plugins.iptvplayer.autoCheckForUpdate.value \
            and 0 < GetVersionNum(self.lastPluginVersion) \
            and GetVersionNum(self.lastPluginVersion) > GetVersionNum(GetIPTVPlayerVerstion()) \
            and self.lastPluginVersion != config.plugins.iptvplayer.updateLastCheckedVersion.value:

            message = _('There is a new version available do you want to update? \nYour version [%s], latest version on server [%s]') % (GetIPTVPlayerVerstion(), self.lastPluginVersion)
            config.plugins.iptvplayer.updateLastCheckedVersion.value = self.lastPluginVersion
            config.plugins.iptvplayer.updateLastCheckedVersion.save()
            configfile.save()
            self.session.openWithCallback(boundFunction(self.answerUpdateAvailable, NoUpdateCallback), MessageBox, text=message, type=MessageBox.TYPE_YESNO)
            return
        NoUpdateCallback()

    def answerUpdateAvailable(self, NoUpdateCallback, ret):
        try:
            if ret:
                self.session.openWithCallback(NoUpdateCallback, IPTVUpdateWindow, UpdateMainAppImpl(self.session), True)
            else:
                NoUpdateCallback()
        except Exception:
            printExc()

    def selectHost(self, arg1=None):
        printDBG(">> selectHost")
        # self.groupObj = None
        self.group = None
        self.host = None
        self.hostName = ''
        self.nextSelIndex = 0
        self.prevSelList = []
        self.categoryList = []
        self.currList = []
        self.currItem = CDisplayListItem()

        if (config.plugins.iptvplayer.group_hosts.value is False or 0 == GetAvailableIconSize()):
            self.selectHostFromSingleList()
        else:
            self.selectGroup()

    def selectGroup(self):
        printDBG(">> selectGroup")
        self.groupObj = IPTVHostsGroups()
        self.displayGroupsList = []
        groupsList = self.groupObj.getGroupsList()
        for item in groupsList:
            self.displayGroupsList.append((item.title, item.name))
        self.displayGroupsList.append((_('All'), 'all'))
        self.displayGroupsList.append((_("Configuration"), "config"))

        if config.plugins.iptvplayer.AktualizacjaWmenu.value:
            self.displayGroupsList.append((_("Update"), "update"))

        self.newDisplayGroupsList = []
        self.session.openWithCallback(self.selectGroupCallback, PlayerSelectorWidget, inList=self.displayGroupsList, outList=self.newDisplayGroupsList, numOfLockedItems=self.getNumOfSpecialItems(self.displayGroupsList), groupName='selectgroup')

    def selectGroupCallback(self, ret):
        printDBG(">> selectGroupCallback")
        # save groups order if user change it at player selection
        if self.newDisplayGroupsList != self.displayGroupsList:
            numOfSpecialItems = self.getNumOfSpecialItems(self.newDisplayGroupsList)
            groupList = []
            for idx in range(len(self.newDisplayGroupsList) - numOfSpecialItems):
                groupList.append(self.newDisplayGroupsList[idx][1])
            self.groupObj.setGroupList(groupList)

        checkUpdate = True
        try:
            if 0 < len(ret) and ret[1] == "update":
                checkUpdate = False
        except Exception:
            pass
        if checkUpdate:
            self.askUpdateAvailable(boundFunction(self.selectGroupCallback2, ret))
        else:
            self.selectGroupCallback2(ret)

    def selectGroupCallback2(self, ret):
        printDBG(">> selectGroupCallback2")
        self.selectItemCallback(ret, 'selectgroup')

    def selectHostFromGroup(self):
        printDBG(">> selectHostFromGroup")
        self.host = None
        self.hostName = ''
        self.nextSelIndex = 0
        self.prevSelList = []
        self.categoryList = []
        self.currList = []
        self.currItem = CDisplayListItem()

        self.displayHostsList = []
        if self.group != 'all':
            hostsList = self.groupObj.getHostsList(self.group)
        else:
            hostsList = []
            sortedList = SortHostsList(GetHostsList(fromList=False, fromHostFolder=True))
            for hostName in sortedList:
                if IsHostEnabled(hostName):
                    hostsList.append(hostName)

        brokenHostList = []
        for hostName in hostsList:
            try:
                title = self.hostsAliases.get('host' + hostName, '')
                if not title:
                    _temp = __import__('Plugins.Extensions.IPTVPlayer.hosts.host' + hostName, globals(), locals(), ['gettytul'], 0) #both p2&p3 accepts absolute imports (level=0)
                    title = _temp.gettytul()
            except Exception:
                printExc('get host name exception for host "%s"' % hostName)
                brokenHostList.append('host' + hostName)
                continue
            self.displayHostsList.append((title, hostName))

        # if there is no order hosts list use old behavior for all group
        if self.group == 'all' and 0 == len(GetHostsOrderList()):
            try:
                self.displayHostsList.sort(key=lambda t: tuple(str(t[0]).lower()))
            except Exception:
                self.displayHostsList.sort()

        # prepare info message when some host or update cannot be used
        errorMessage = ""
        if len(brokenHostList) > 0:
            errorMessage = _("Following host are broken or additional python modules are needed.") + '\n' + '\n'.join(brokenHostList)

        if "" != errorMessage and True is self.showHostsErrorMessage:
            self.showHostsErrorMessage = False
            self.session.openWithCallback(self.displayListOfHostsFromGroup, MessageBox, errorMessage, type=MessageBox.TYPE_INFO, timeout=10)
        else:
            self.displayListOfHostsFromGroup()
        return

    def displayListOfHostsFromGroup(self, arg=None):
        printDBG(">> displayListOfHostsFromGroup")
        self.newDisplayHostsList = []
        if len(self.displayHostsList):
            self.session.openWithCallback(self.selectHostFromGroupCallback, PlayerSelectorWidget, inList=self.displayHostsList, outList=self.newDisplayHostsList, numOfLockedItems=0, groupName=self.group, groupObj=self.groupObj)
        else:
            msg = _('There is no hosts in this group.')
            self.session.openWithCallback(self.selectHost, MessageBox, msg, type=MessageBox.TYPE_INFO, timeout=10)

    def selectHostFromGroupCallback(self, ret):
        printDBG(">> selectHostFromGroupCallback")

        # save hosts order if user change it at player selection
        if self.newDisplayHostsList != self.displayHostsList:
            hostsList = []
            for idx in range(len(self.newDisplayHostsList)):
                hostsList.append(self.newDisplayHostsList[idx][1])
            if self.group != 'all':
                self.groupObj.setHostsList(self.group, hostsList)
            else:
                SaveHostsOrderList(hostsList)
        self.groupObj.flushAddedHosts()
        self.askUpdateAvailable(boundFunction(self.selectHostFromGroupCallback2, ret))

    def selectHostFromGroupCallback2(self, ret):
        printDBG(">> selectHostFromGroupCallback2")
        self.selectItemCallback(ret, 'selecthostfromgroup')

    def selectHostFromSingleList(self):
        self.displayHostsList = []
        sortedList = SortHostsList(GetHostsList(fromList=False, fromHostFolder=True))
        brokenHostList = []
        for hostName in sortedList:
            if IsHostEnabled(hostName):
                try:
                    title = self.hostsAliases.get('host' + hostName, '')
                    if not title:
                        _temp = __import__('Plugins.Extensions.IPTVPlayer.hosts.host' + hostName, globals(), locals(), ['gettytul'], 0) #both p2&p3 accepts absolute imports (level=0)
                        reload(_temp) #to assure we're using latest code, e.g. during dev
                        title = _temp.gettytul()
                except Exception:
                    printExc('get host name exception for host "%s"' % hostName)
                    brokenHostList.append('host' + hostName)
                    continue

                # The 'http...' in host titles is annoying on regular choiceBox and impacts sorting.
                # To simplify choiceBox usage and clearly show service is a webpage, list is build using the "<service name> (<service URL>)" schema.
                if (config.plugins.iptvplayer.ListaGraficzna.value == False or 0 == GetAvailableIconSize()) and title[:4] == 'http':
                    try:
                        title = ('%s   (%s)') % ('.'.join(title.replace('://', '.').replace('www.', '').split('.')[1:-1]), title)
                    except Exception:
                        pass
                self.displayHostsList.append((title, hostName))
        # if there is no order hosts list use old behavior
        if 0 == len(GetHostsOrderList()):
            try:
                self.displayHostsList.sort(key=lambda t: tuple(str(t[0]).lower()))
            except Exception:
                self.displayHostsList.sort()
        self.displayHostsList.append((_("Configuration"), "config"))

        # prepare info message when some host or update cannot be used
        errorMessage = ""
        if len(brokenHostList) > 0:
            errorMessage = _("Following host are broken or additional python modules are needed.") + '\n' + '\n'.join(brokenHostList)

        if config.plugins.iptvplayer.AktualizacjaWmenu.value:
            self.displayHostsList.append((_("Update"), "update"))

        if "" != errorMessage and True is self.showHostsErrorMessage:
            self.showHostsErrorMessage = False
            self.session.openWithCallback(self.displayListOfHosts, MessageBox, errorMessage, type=MessageBox.TYPE_INFO, timeout=10)
        else:
            self.displayListOfHosts()
        return

    def displayListOfHosts(self, arg=None):
        if config.plugins.iptvplayer.ListaGraficzna.value == False or 0 == GetAvailableIconSize():
            self.newDisplayHostsList = None
            self.session.openWithCallback(self.selectHostCallback, ChoiceBox, title=_("Select service"), list=self.displayHostsList)
        else:
            self.newDisplayHostsList = []
            self.session.openWithCallback(self.selectHostCallback, PlayerSelectorWidget, inList=self.displayHostsList, outList=self.newDisplayHostsList, numOfLockedItems=self.getNumOfSpecialItems(self.displayHostsList), groupName='selecthost')
        return

    def getNumOfSpecialItems(self, inList, filters=['config', 'update', 'all']):
        numOfSpecialItems = 0
        for item in inList:
            if item[1] in filters:
                numOfSpecialItems += 1
        return numOfSpecialItems

    def selectHostCallback(self, ret):
        printDBG(">> selectHostCallback")
        # save hosts order if user change it at player selection
        if self.newDisplayHostsList is not None and self.newDisplayHostsList != self.displayHostsList:
            numOfSpecialItems = self.getNumOfSpecialItems(self.newDisplayHostsList)
            hostsList = []
            for idx in range(len(self.newDisplayHostsList) - numOfSpecialItems):
                hostsList.append(self.newDisplayHostsList[idx][1])
            SaveHostsOrderList(hostsList)

        checkUpdate = True
        try:
            if 0 < len(ret) and ret[1] == "update":
                checkUpdate = False
        except Exception:
            pass
        if checkUpdate:
            self.askUpdateAvailable(boundFunction(self.selectHostCallback2, ret))
        else:
            self.selectHostCallback2(ret)

    def selectHostCallback2(self, ret):
        printDBG(">> selectHostCallback2")
        self.selectItemCallback(ret, 'selecthost')

    def selectItemCallback(self, ret, type):
        printDBG(">> selectItemCallback ret[%s] type[%s]" % (ret, type))
        hasIcon = False
        nextFunction = None
        prevFunction = None
        protectedByPin = False
        if ret:
            if ret[1] == "config":
                nextFunction = self.runConfig
                prevFunction = self.selectHost
                protectedByPin = config.plugins.iptvplayer.configProtectedByPin.value
            elif ret[1] == "config_hosts":
                nextFunction = self.runConfigHosts
                if type == 'selecthost':
                    prevFunction = self.selectHost
                else:
                    prevFunction = self.selectHostFromGroup
                protectedByPin = config.plugins.iptvplayer.configProtectedByPin.value
            elif ret[1] == "config_groups":
                nextFunction = self.runConfigGroupsMenu
                prevFunction = self.selectHost
                protectedByPin = config.plugins.iptvplayer.configProtectedByPin.value
            elif ret[1] == "noupdate":
                self.close()
                return
            elif ret[1] == "update":
                self.session.openWithCallback(self.selectHost, IPTVUpdateWindow, UpdateMainAppImpl(self.session))
                return
            elif ret[1] == "IPTVDM":
                if type in ['selecthost', 'selectgroup']:
                    self.runIPTVDM(self.selectHost)
                elif type == 'selecthostfromgroup':
                    self.runIPTVDM(self.selectHostFromGroup)
                return
            elif type in ['selecthost', 'selecthostfromgroup']:
                self.hostTitle = ret[0]
                self.hostName = ret[1]
                self.loadHost()
            elif type == 'selectgroup':
                self.group = ret[1]
                self.selectHostFromGroup()
                return

            if self.showMessageNoFreeSpaceForIcon and hasIcon:
                self.showMessageNoFreeSpaceForIcon = False
                self.session.open(MessageBox, (_("There is no free space on the drive [%s].") % config.plugins.iptvplayer.SciezkaCache.value) + "\n" + _("New icons will not be available."), type=MessageBox.TYPE_INFO, timeout=10)
        elif type in ['selecthost', 'selectgroup']:
            self.close()
            return
        else:
            self.selectHost()
            return

        if nextFunction and prevFunction:
            if True is protectedByPin:
                from Plugins.Extensions.IPTVPlayer.components.iptvpin import IPTVPinWidget
                self.session.openWithCallback(boundFunction(self.checkPin, nextFunction, prevFunction), IPTVPinWidget, title=_("Enter pin"))
            else:
                nextFunction()

    def runConfigHosts(self):
        self.enabledHostsListOld = GetEnabledHostsList()
        self.session.openWithCallback(self.configHostsCallback, ConfigHostsMenu, GetListOfHostsNames())

    def configHostsCallback(self, arg1=None):
        if IsUpdateNeededForHostsChangesCommit(self.enabledHostsListOld):
            message = _('Some changes will be applied only after plugin update.\nDo you want to perform update now?')
            self.session.openWithCallback(self.askForUpdateCallback, MessageBox, text=message, type=MessageBox.TYPE_YESNO)
        if self.group is not None:
            self.selectHostFromGroup()
        else:
            self.selectHost()

    def runConfigGroupsMenu(self):
        self.session.openWithCallback(self.selectHost, ConfigGroupsMenu)

    def askForUpdateCallback(self, arg1=None):
        if arg1:
            self.session.openWithCallback(self.selectHost, IPTVUpdateWindow, UpdateMainAppImpl(self.session, allowTheSameVersion=True))
        elif self.group != None:
            self.selectHostFromGroup()
        else:
            self.selectHost()

    def runConfig(self):
        self.session.openWithCallback(self.configCallback, ConfigMenu)

    def runConfigHostIfAllowed(self):
        if config.plugins.iptvplayer.configProtectedByPin.value:
            from Plugins.Extensions.IPTVPlayer.components.iptvpin import IPTVPinWidget
            self.session.openWithCallback(boundFunction(self.checkPin, self.runConfigHost, None), IPTVPinWidget, title=_("Enter pin"))
        else:
            self.runConfigHost()

    def runConfigHost(self):
        self.session.openWithCallback(self.runConfigHostCallBack, ConfigHostMenu, hostName=self.hostName)

    def runConfigHostCallBack(self, confgiChanged=False):
        if confgiChanged:
            self.loadHost()

    def checkPin(self, callbackFun, failCallBackFun, pin=None):
        # the player PIN (plugin / configuration protection); a host's PIN is asked by
        # iptvhostpin.AskHostPin (loadHost() below)
        if pin is not None:
            if pin == config.plugins.iptvplayer.pin.value:
                callbackFun()
            else:
                self.session.openWithCallback(self.close, MessageBox, _("Pin incorrect!"), type=MessageBox.TYPE_INFO, timeout=5)
        else:
            if failCallBackFun:
                failCallBackFun()

    def loadHost(self):
        self.hostFavTypes = []
        try:
            _temp = __import__('Plugins.Extensions.IPTVPlayer.hosts.host' + self.hostName, globals(), locals(), ['IPTVHost'], 0) #both p2&p3 accepts absolute imports (level=0)
            reload(_temp) #to assure we're using latest code, e.g. during dev
            try:
                # which host file a log comes from (forum reports with single replaced hosts)
                printDBG("loadHost [%s] %s" % (self.hostName, GetHostLoadInfo(self.hostName, _temp)))
            except Exception:
                printExc()
            self.host = _temp.IPTVHost()
            if not isinstance(self.host, IHost):
                printDBG("Host [%r] does not inherit from IHost" % self.hostName)
                self.close()
                return
        except Exception as e:
            printExc('Cannot import class IPTVHost for host [%r]' % self.hostName)
            errorMessage = [_('Loading %s failed due to following error:') % self.hostName]
            elines = traceback.format_exc().splitlines()
            errorMessage.append("%s" % '\n'.join(elines[-3:]))
            self.session.open(MessageBox, '\n'.join(errorMessage), type=MessageBox.TYPE_ERROR, timeout=10)
            self.setStatusTex(_("Failed: %s") % e)
            return

        try:
            protectedByPin = self.host.isProtectedByPinCode() and not IsHostUnlocked(self.hostName)
        except Exception:
            printExc()
            protectedByPin = False

        if protectedByPin:
            # the right PIN unlocks the host until E2iPlayer is closed (also its favourites); a wrong one shows
            # "Pin incorrect!" and goes back to the host selection, like leaving the PIN dialog
            AskHostPin(self.session, self.hostName, self.loadHostData, onWrong=self.selectHost, onCancel=self.selectHost)
        else:
            self.loadHostData()

    def loadHostData(self):
        try:
            self.session.summary.setText(self.hostName)
        except Exception:
            printExc()
        self.activePlayer = CMoviePlayerPerHost(self.hostName)

        # change logo for player
        self["playerlogo"].hide()
        try:
            self.session.summary.LCD_hide('LCDlogo')
        except Exception:
            printExc()
        try:
            hRet = self.host.getLogoPath()
            if hRet.status == RetHost.OK and len(hRet.value):
                logoPath = hRet.value[0]
                if logoPath != '':
                    printDBG('Logo Path: ' + logoPath)
                    if not self["playerlogo"].checkDecodeNeeded(logoPath):
                        self["playerlogo"].show()
                    else:
                        self["playerlogo"].decodeCover(logoPath, self.updateCover, "playerlogo")
                    self.session.summary.LCD_showPic('LCDlogo', logoPath)
        except Exception:
            printExc()

        # get types of items which can be added as favourites
        self.hostFavTypes = []
        try:
            hRet = self.host.getSupportedFavoritesTypes()
            if hRet.status == RetHost.OK:
                self.hostFavTypes = hRet.value
        except Exception:
            printExc('The current host crashed')

        # request initial list from host
        self.getInitialList()
    # end selectHostCallback(self, ret):

    def selectLinkForCurrVideo(self, customUrlItems=None):
        if not self.visible and not (self.autoPlaySeqStarted and
           config.plugins.iptvplayer.autoplay_start_delay.value == 0):
            self.setStatusTex("")
            self.showWindow()

        item = self.getSelItem()
        if item.type not in [CDisplayListItem.TYPE_VIDEO, CDisplayListItem.TYPE_AUDIO,
                             CDisplayListItem.TYPE_PICTURE, CDisplayListItem.TYPE_DATA]:
            printDBG("Incorrect item type[%s]" % item.type)
            return

        if None is customUrlItems:
            links = item.urlItems
        else:
            links = customUrlItems

        for link in links:
            printDBG("selectLinkForCurrVideo: |%s| %s |%s| %s" % (link.name, type(link.name), link.url, type(link.url)))
            link.name = ensure_str(link.name)
            link.url = ensure_str(link.url)

        #There is no free links for current video
        numOfLinks = len(links)
        if 0 == numOfLinks:
            self._currentLinkOptions = None
            if not self.checkAutoPlaySequencer():
                message = _("No valid links available.")
                lastErrorMsg = GetIPTVPlayerLastHostError()
                if '' != lastErrorMsg:
                    message += "\n" + lastHostErrorText(lastErrorMsg)
                lastExcMSG = getExcMSG(True)
                if isExceptionForUser(lastExcMSG, lastErrorMsg):
                    message += "\n" + _("Last Exception error: '%s'") % lastExcMSG
                self.session.open(MessageBox, message, type=MessageBox.TYPE_INFO, timeout=10)
            return
        elif 1 == numOfLinks or self.autoPlaySeqStarted:
            # call manualy selectLinksCallback - start VIDEO without links selection
            self._currentLinkOptions = links
            self.selectLinksCallback(IPTVChoiceBoxItem(" ", "", links[0]))  # name of item - not displayed so empty
            return

        self._currentLinkOptions = links
        options = []
        for link in links:
            options.append(IPTVChoiceBoxItem(link.name, "", link, failed=link.failed))

        self.session.openWithCallback(self.selectLinksCallback, IPTVChoiceBoxWidget, {'width': 600, 'height': self._getLinkPickerHeight(), 'current_idx': 0, 'title': _("Select link"), 'options': options, 'list_class': IPTVLinkChoiceBoxList})

    def _getLinkPickerHeight(self):
        # IPTVChoiceBoxWidget's skin is defined in a fixed 1280x720 reference space
        # and scaled per-axis to the real screen resolution by the skin engine, so
        # these are reference-space pixel heights, not real ones. Tuned so HD and
        # FullHD both show 12 rows before the list starts scrolling (up from ~6/~9
        # at the previous default of 300), and SD gets a few more rows too.
        resType = self.getSkinResolutionType()
        if resType == 'sd':
            return 370
        elif resType == 'hd':
            return 380
        elif resType == 'hd_ready':
            return 480
        return 300

    def selectLinksCallback(self, retArg):
        printDBG("selectLinksCallback: retArg = |%s|" % str(retArg))
        if retArg is None:
            # user cancelled the picker without trying any link - there's nothing
            # wrong, so don't show a "No valid links" error for it
            return
        if isinstance(retArg, IPTVChoiceBoxItem) and isinstance(retArg.privateData, CUrlItem):
            link = retArg.privateData
            videoUrl = link.url
            if isinstance(videoUrl, basestring) and len(videoUrl) > 3:
                # check if we need to resolve this URL (strict '1' check, same as the
                # original ChoiceBox-based code - some hosts store this as a string,
                # and a plain truthiness check would wrongly treat "0" as needing resolve)
                if str(link.urlNeedsResolve) == '1':
                    # call resolve link from host
                    self._resolvingLinkItem = link
                    self.requestListFromHost('ResolveURL', -1, videoUrl)
                else:
                    list = []
                    list.append(videoUrl)
                    self.playVideo(RetHost(status=RetHost.OK, value=list))
                return
        self.playVideo(RetHost(status=RetHost.ERROR, value=[]))
    # end selectLinksCallback(self, retArg):

    def checkBuffering(self, url):
        # check flag forcing of the using/not using buffering
        if 'iptv_buffering' in url.meta:
            if "required" == url.meta['iptv_buffering']:
                # the stream only plays through a downloader, e.g. HLS segments the players' demuxer refuses
                return True
            elif "forbidden" == url.meta['iptv_buffering']:
                return False
        if "|" in url:
            # header-pipe urls and the merge:// link of separate video / audio; exteplayer3 plays merge:// with -x,
            # before version 188 (186) it froze on a live HLS master with an audio switch
            if not (url.startswith('merge://') and self._directPlayerValue() == 'exteplayer' and ExtePlayer3Version() >= 188):
                return True

        # check based on protocol
        protocol = url.meta.get('iptv_proto', '')
        protocol = url.meta.get('iptv_proto', '')
        if protocol in ['f4m', 'uds']:
            return True  # supported only in buffering mode
        elif protocol in ['http', 'https']:
            return config.plugins.iptvplayer.buforowanie.value
        elif 'rtmp' == protocol:
            return config.plugins.iptvplayer.buforowanie_rtmp.value
        elif protocol in ['m3u8', 'em3u8']:
            return config.plugins.iptvplayer.buforowanie_m3u8.value

    def _directPlayerValue(self):
        # the player a stream without buffering goes to ('exteplayer', 'extgstplayer', 'mini', 'standard')
        try:
            # the configured slot only when the host has no player of its own (GetMoviePlayer logs and checks binaries)
            player = self.activePlayer.get('player', None)
            if player is None:
                player = self.getMoviePlayer(False, self.useAlternativePlayer)
            return player.value
        except Exception:
            printExc()
            return ''

    def _dropBufferingFixedByPlayer(self, url):
        # "required" with an iptv_buffering_reason the installed exteplayer3 has a fix for: played directly when
        # exteplayer3 is the player (the host does not know the player, gstplayer still needs the buffering)
        reasons = [item for item in url.meta.get('iptv_buffering_reason', '').split(',') if item]
        if not reasons or url.meta.get('iptv_buffering', '') not in ('required', 'remux'):
            return url
        if self._directPlayerValue() != 'exteplayer' or not all(ExtePlayer3CoversBufferingReason(item) for item in reasons):
            return url
        printDBG("playVideo: exteplayer3 %d covers %s, iptv_buffering %s dropped" % (ExtePlayer3Version(), reasons, url.meta['iptv_buffering']))
        meta = dict(url.meta)
        meta.pop('iptv_buffering', None)
        return strwithmeta(str(url), meta)

    def _mergeToHlsMasterWithoutFFmpeg(self, url):
        # an HLS variant + separate audio rendition (merge://) is buffered through ffmpeg unless exteplayer3 >= 188
        # plays it itself; without /usr/bin/ffmpeg (VTi, images without the package) the buffering stops with
        # "Utility ffmpeg can not be found" - the HLS master goes to the player instead, its demuxer picks the audio
        master = url.meta.get('iptv_hls_master', '')
        if not url.startswith('merge://') or not master or not self.checkBuffering(url):
            return url
        if url.meta.get('iptv_buffering', '') in ('required', 'remux') or IsExecutable('/usr/bin/ffmpeg'):
            return url
        printDBG("playVideo: merge:// needs ffmpeg buffering, no ffmpeg - HLS master [%s] played instead" % master)
        meta = dict((key, value) for key, value in url.meta.items() if key not in (
            'audio_url', 'video_url', 'ff_out_container', 'iptv_audio_lang', 'iptv_audio_label', 'iptv_extra_audios', 'iptv_hls_master'))
        meta['iptv_proto'] = 'm3u8'
        return strwithmeta(master, meta)

    def isUrlBlocked(self, url, type):
        protocol = url.meta.get('iptv_proto', '')
        if ".wmv" == self.getFileExt(url, type) and config.plugins.iptvplayer.ZablokujWMV.value:
            return True, _("Format 'wmv' blocked in configuration.")
        elif '' == protocol:
            return True, _("Unknown protocol [%s]") % url
        return False, ''

    def getFileExt(self, url, type):
        format = url.meta.get('iptv_format', '')
        if '' != format:
            return '.' + format
        protocol = url.meta.get('iptv_proto', '')

        fileExtension = ''
        tmp = url.lower().split('?', 1)[0]
        for item in ['avi', 'flv', 'mp4', 'ts', 'mov', 'wmv', 'mpeg', 'mpg', 'mkv', 'vob', 'divx', 'm2ts', 'mp3', 'm4a', 'ogg', 'wma', 'fla', 'wav', 'flac']:
            if tmp.endswith('.' + item):
                fileExtension = '.' + item
                break

        if '' == fileExtension:
            if protocol in ['mms', 'mmsh', 'rtsp']:
                fileExtension = '.wmv'
            elif protocol in ['f4m', 'uds', 'rtmp']:
                fileExtension = '.flv'
            else:
                if type == CDisplayListItem.TYPE_VIDEO:
                    fileExtension = '.mp4'  # default video extension
                else:
                    fileExtension = '.mp3'  # default audio extension
        return fileExtension

    def getMoviePlayer(self, buffering=False, useAlternativePlayer=False):
        printDBG("getMoviePlayer")
        return GetMoviePlayer(buffering, useAlternativePlayer)

    def writeCurrentTitleToFile(self, title):
        titleFilePath = config.plugins.iptvplayer.curr_title_file.value
        if "" != titleFilePath:
            try:
                with open(titleFilePath, 'w') as titleFile:
                    titleFile.write(title)
            except Exception:
                printExc()
        if config.plugins.iptvplayer.set_curr_title.value:
            try:
                from enigma import evfd
            except ImportError:  # not in every image (DreamOS)
                return
            try:
                title = CParsingHelper.getNormalizeStr(title)
                evfd.getInstance().vfd_write_string(title[0:17])
            except Exception:
                printExc()

    def playVideo(self, ret):
        printDBG("playVideo")
        url = ''
        if RetHost.OK == ret.status:
            if len(ret.value) > 0:
                url = ret.value[0]

        self.setStatusTex("")
        self["list"].show()

        if url != '' and CDisplayListItem.TYPE_PICTURE == self.currItem.type:
            self.session.openWithCallback(self.leavePicturePlayer, IPTVPicturePlayerWidget, url, config.plugins.iptvplayer.bufferingPath.value, self.currItem.name, {'seq_mode': self.autoPlaySeqStarted})
        elif url != '' and self.isDownloadableType(self.currItem.type):
            printDBG("playVideo url[%s]" % url)
            if self.currItem.type == CDisplayListItem.TYPE_DATA:
                recorderMode = True
            else:
                recorderMode = self.recorderMode
            url = urlparser.decorateUrl(url)
            # a host may name the downloaded file differently from the row (hostxxx HQPORNER: "<performers> - <title>")
            titleOfMovie = ensure_str((url.meta.get('iptv_download_title', '') if recorderMode else '') or self.currItem.name).replace('/', '-').replace(':', '-').replace('*', '-').replace('?', '-').replace('"', '-').replace('<', '-').replace('>', '-').replace('|', '-')
            fileExtension = self.getFileExt(url, self.currItem.type)

            blocked, reaseon = self.isUrlBlocked(url, self.currItem.type)
            if blocked:
                self.session.open(MessageBox, reaseon, type=MessageBox.TYPE_INFO, timeout=10)
                return

            if not recorderMode:
                url = self._dropBufferingFixedByPlayer(url)
                url = self._mergeToHlsMasterWithoutFFmpeg(url)
                if url.meta.get('iptv_drm_keys') and self._directPlayerValue() != 'exteplayer':
                    # ClearKey (CENC): only exteplayer3 decrypts with the keys - another player would stop without a word
                    self.stopAutoPlaySequencer()
                    self.session.open(MessageBox, _("Video with DRM protection."), type=MessageBox.TYPE_INFO, timeout=10)
                    return
            if url.startswith('file://'):
                isBufferingMode = False
            elif url.meta.get('iptv_buffering', '') in ('required', 'forbidden'):
                # the stream itself demands it, this overrides the player chosen for the host
                isBufferingMode = self.checkBuffering(url)
            else:
                isBufferingMode = self.activePlayer.get('buffering', self.checkBuffering(url))
                if not isBufferingMode and url.startswith('merge://') and self._directPlayerValue() != 'exteplayer':
                    # a player chosen "without buffering" for this host: only exteplayer3 joins separate video / audio
                    isBufferingMode = True
            bufferingPath = config.plugins.iptvplayer.bufferingPath.value
            downloadingPath = config.plugins.iptvplayer.NaszaSciezka.value
            destinationPath = downloadingPath if recorderMode else bufferingPath

            if recorderMode or isBufferingMode:
                errorTab = []
                if not os_path.exists(destinationPath):
                    iptvtools_mkdirs(destinationPath)

                if not os_path.isdir(destinationPath):
                    errorTab.append(_("Directory \"%s\" does not exists.") % destinationPath)
                    errorTab.append(_("Please set valid %s in the %s configuration.") % (_("downloads location") if recorderMode else _("buffering location"), 'E2iPlayer'))
                else:
                    requiredSpace = 3 * 512 * 1024 * 1024  # 1,5 GB
                    availableSpace = iptvtools_FreeSpace(destinationPath, requiredSpace=None, unitDiv=1)
                    if requiredSpace > availableSpace:
                        errorTab.append(_("There is no enough free space in the folder \"%s\".") % destinationPath)
                        errorTab.append(_("\tDisk space required: %s") % formatBytes(requiredSpace))
                        errorTab.append(_("\tDisk space available: %s") % formatBytes(availableSpace))

                if errorTab:
                    errorTab.append("\n")
                    errorTab.append(_("Tip! You can connect USB flash drive to fix this problem."))
                    self.stopAutoPlaySequencer()
                    self.session.open(MessageBox, '\n'.join(errorTab), type=MessageBox.TYPE_INFO, timeout=10)
                    return

            global gDownloadManager
            if recorderMode:
                if None is not gDownloadManager:
                    if IsUrlDownloadable(url):
                        fullFilePath = downloadingPath + '/' + titleOfMovie + fileExtension
                        dmItem = DMItem(url, fullFilePath)
                        try:
                            hostName, itemUrl = self._getRowSource(self.currItem.itemIdx, self.currItem)
                            dmItem.itemKey = iptvdownloaded.getItemKey(hostName, itemUrl, self.currItem.name)
                        except Exception:
                            printExc()
                        ret = gDownloadManager.addToDQueue(dmItem)
                        if ret:
                            self.refreshRowMarkers()
                    else:
                        ret = False
                        self.session.open(MessageBox, _("File can not be downloaded. Protocol [%s] is unsupported") % url.meta.get('iptv_proto', ''), type=MessageBox.TYPE_INFO, timeout=10)
                    if ret:
                        if not self.checkAutoPlaySequencer():
                            if config.plugins.iptvplayer.IPTVDMShowAfterAdd.value:
                                self.runIPTVDM()
                            else:
                                self.session.open(MessageBox, _("File [%s] was added to downloading queue.") % titleOfMovie, type=MessageBox.TYPE_INFO, timeout=10)
                    else:
                        self.stopAutoPlaySequencer()
                else:
                    self.stopAutoPlaySequencer()
            else:
                # genuinely about to stream (not download) and every earlier check
                # (blocked url, missing directory, low disk space) already passed -
                # this is the only place that marks the item "started"
                try:
                    if hasattr(self.host, 'markItemAsStarted'):
                        self.host.markItemAsStarted(self["list"].getCurrentIndex())
                except Exception:
                    printExc()

                self.prevVideoMode = GetE2VideoMode()
                printDBG("Current video mode [%s]" % self.prevVideoMode)
                gstAdditionalParams = {'defaul_videomode': self.prevVideoMode, 'host_name': self.hostName, 'external_sub_tracks': url.meta.get('external_sub_tracks', []), 'iptv_refresh_cmd': url.meta.get('iptv_refresh_cmd', '')}  # default_player_videooptions
                # the cover of the row for the colour LCD of the player and the buffering screen
                try:
                    iconUrl = self.currItem.iconimage
                    if iconUrl and self.iconMenager and not self.iconMenager.isIconFailed(iconUrl):
                        gstAdditionalParams['cover_path'] = self.iconMenager.getIconPathFromAAueue(iconUrl)
                except Exception:
                    printExc()
                # the row for the title's 16:9 picture on the LCD (settings "Use 16:9 pictures" + cover on the LCD):
                # a copy, the player's worker thread looks it up
                try:
                    if self.currItem.type == CDisplayListItem.TYPE_VIDEO:
                        rawItem = self._rawRow(self.currItem)
                        if isinstance(rawItem, dict) and not (rawItem.get('live') or rawItem.get('is_live')):
                            gstAdditionalParams['lcd_image169_item'] = dict(rawItem)
                except Exception:
                    printExc()
                # MENU -> "Description" in the player when the link has no description of its own
                gstAdditionalParams['info_description'] = getattr(self.currItem, 'description', '') or ''
                if self.currItem.type == CDisplayListItem.TYPE_AUDIO:
                    gstAdditionalParams['show_iframe'] = config.plugins.iptvplayer.show_iframe.value
                    gstAdditionalParams['iframe_file_start'] = config.plugins.iptvplayer.iframe_file.value
                    gstAdditionalParams['iframe_file_end'] = config.plugins.iptvplayer.clear_iframe_file.value
                    if 'sh4' == config.plugins.iptvplayer.plarform.value:
                        gstAdditionalParams['iframe_continue'] = True
                    else:
                        gstAdditionalParams['iframe_continue'] = False

                self.writeCurrentTitleToFile(titleOfMovie)
                if isBufferingMode:
                    self.session.nav.stopService()
                    player = self.activePlayer.get('player', self.getMoviePlayer(True, self.useAlternativePlayer))
                    self.session.openWithCallback(self.leaveMoviePlayer, E2iPlayerBufferingWidget, url, bufferingPath, downloadingPath, titleOfMovie, player.value, self.bufferSize, gstAdditionalParams, gDownloadManager, fileExtension)
                else:
                    self.session.nav.stopService()
                    player = self.activePlayer.get('player', self.getMoviePlayer(False, self.useAlternativePlayer))
                    if "mini" == player.value:
                        self.session.openWithCallback(self.leaveMoviePlayer, IPTVMiniMoviePlayer, url, titleOfMovie)
                    elif "standard" == player.value:
                        self.session.openWithCallback(self.leaveMoviePlayer, IPTVStandardMoviePlayer, url, titleOfMovie)
                    else:
                        if "extgstplayer" == player.value:
                            playerVal = 'gstplayer'
                            gstAdditionalParams['download-buffer-path'] = ''
                            gstAdditionalParams['ring-buffer-max-size'] = 0
                            if 'sh4' == config.plugins.iptvplayer.plarform.value: # use default value, due to small amount of RAM
                                #use the default value, due to small amount of RAM
                                #in the future it will be configurable
                                gstAdditionalParams['buffer-duration'] = -1
                                gstAdditionalParams['buffer-size'] = 0
                            else:
                                gstAdditionalParams['buffer-duration'] = 18000 # 300min
                                gstAdditionalParams['buffer-size'] = 10240 # 10MB
                        else:
                            assert ("exteplayer" == player.value)
                            playerVal = 'eplayer'
                        self.session.openWithCallback(self.leaveMoviePlayer, IPTVExtMoviePlayer, url, titleOfMovie, None, playerVal, gstAdditionalParams)
        else:
            # There was problem in resolving direct link for video
            if not self.checkAutoPlaySequencer():
                self.session.open(MessageBox, _("No valid links available."), type=MessageBox.TYPE_INFO, timeout=10)
    # end playVideo(self, ret):

    def leaveMoviePlayer(self, answer=None, lastPosition=None, clipLength=None, *args, **kwargs):
        self.writeCurrentTitleToFile("")
        videoMode = GetE2VideoMode()
        printDBG("Current video mode [%s], previus video mode [%s]" % (videoMode, self.prevVideoMode))
        if None not in [self.prevVideoMode, videoMode] and self.prevVideoMode != videoMode:
            printDBG("Restore previus video mode")
            SetE2VideoMode(self.prevVideoMode)

        try:
            if answer is not None:
                self.stopAutoPlaySequencer()
        except Exception:
            printExc()

        if not config.plugins.iptvplayer.disable_live.value and not self.autoPlaySeqStarted:
            self.session.nav.playService(self.currentService)

        if lastPosition is not None and clipLength is not None and clipLength > 0:
            try:
                if config.plugins.iptvplayer.favourites_use_watched_flag.value and (lastPosition * 100 / clipLength) > 95 and hasattr(self.host, 'markItemAsViewed'):
                    currSelIndex = self["list"].getCurrentIndex()
                    self.requestListFromHost('MarkItemAsViewed', currSelIndex)
                    return
            except Exception:
                printExc()

        self.checkAutoPlaySequencer()

    def leavePicturePlayer(self, answer=None, lastPosition=None, *args, **kwargs):
        zap = {'zap_next': 1, 'zap_prev': -1}.get(answer, 0)
        if zap:
            self.zapToPicture(zap)
            return
        self.checkAutoPlaySequencer()

    def zapToPicture(self, direction):
        # arrows / CH+ CH- in the picture player: the next / previous picture row of the list (other rows are skipped,
        # live TV stays as it is - the picture player does not stop it); a running sequencer goes on from there
        idx = self.getSelIndex()
        if -1 != idx:
            idx += direction
            while 0 <= idx < len(self.currList):
                row = self.currList[idx]
                if row.type == CDisplayListItem.TYPE_PICTURE and not self._itemNeedsPin(row):
                    self["list"].moveToIndex(idx)
                    self.ok_pressed('zap')
                    return
                idx += direction
        self.stopAutoPlaySequencer()
        self.showWindow()
        message = _("There is no next item in this list.") if direction > 0 else _("There is no previous item in this list.")
        self.session.open(MessageBox, message, type=MessageBox.TYPE_INFO, timeout=5)

    def requestListFromHost(self, type, currSelIndex=-1, privateData=''):

        if not self.isInWorkThread():
            self["list"].hide()
            GetIPTVSleep().Reset()
            # an empty list / "No valid links" only names errors of this request: printExc keeps the last
            # exception of any host or of the player until someone reads it
            getExcMSG(True)

            if type not in ['ForVideoLinks', 'ResolveURL', 'ForArticleContent', 'ForFavItem', 'PerformCustomAction']:
                # hide bottom panel
                self["cover"].hide()
                self["console"].setText('')

            if (type == 'ForItem' or type == 'ForSearch') and getattr(self.currItem, 'type', None) not in CDisplayListItem.NON_NAVIGATING_TYPES:
                self.prevSelList.append(self.currSelIndex)
                if type == 'ForSearch':
                    self.categoryList.append(CategoryPathEntry(ensure_str(_("Search results"))))
                else:
                    entry = CategoryPathEntry(ensure_str(self.currItem.name))
                    entry.pagerKind = PagerKind(self.currItem)
                    if entry.pagerKind:
                        entry.item = self.currItem
                    self.categoryList.append(entry)
                # new list, so select first index
                self.nextSelIndex = 0

            selItem = None
            if currSelIndex > -1 and len(self.currList) > currSelIndex:
                selItem = self.currList[currSelIndex]
                if self.isPlayableType(selItem.type) and selItem.itemIdx > -1 and len(self.currList) > selItem.itemIdx:
                    currSelIndex = selItem.itemIdx

            dots = ""  # _("...............")
            IDS_DOWNLOADING = _("Downloading") + dots
            IDS_LOADING = _("Loading") + dots
            IDS_REFRESHING = _("Refreshing") + dots
            try:
                if type == 'Refresh':
                    self.setStatusTex(IDS_REFRESHING)
                    self.workThread = asynccall.AsyncMethod(self.host.getCurrentList, boundFunction(self.callbackGetList, {'refresh': 1, 'selIndex': currSelIndex}), True)(1)
                elif type == 'ForMore':
                    self.setStatusTex(IDS_DOWNLOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getMoreForItem, boundFunction(self.callbackGetList, {'refresh': 2, 'selIndex': currSelIndex}), True)(currSelIndex)
                elif type == 'Initial':
                    self.setStatusTex(IDS_DOWNLOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getInitList, boundFunction(self.callbackGetList, {}), True)()
                elif type == 'Previous':
                    self.setStatusTex(IDS_DOWNLOADING)
                    if isinstance(privateData, int) and 1 < privateData:
                        # EXIT over paged lists: several host levels back at once (back_pressed)
                        self.workThread = asynccall.AsyncMethod(self._getPrevLists, boundFunction(self.callbackGetList, {}), True)(privateData)
                    else:
                        self.workThread = asynccall.AsyncMethod(self.host.getPrevList, boundFunction(self.callbackGetList, {}), True)()
                elif type == 'ForItem':
                    self.setStatusTex(IDS_DOWNLOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getListForItem, boundFunction(self.callbackGetList, {}), True)(currSelIndex, 0, selItem)
                elif type == 'ForVideoLinks':
                    self.setStatusTex(IDS_LOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getLinksForVideo, self.selectHostVideoLinksCallback, True)(currSelIndex, selItem)
                elif type == 'ResolveURL':
                    self.setStatusTex(IDS_LOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getResolvedURL, self.getResolvedURLCallback, True)(privateData)
                elif type == 'ForSearch':
                    self.setStatusTex(IDS_LOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getSearchResults, boundFunction(self.callbackGetList, {}), True)(self.searchPattern, self.searchType)
                elif type == 'ForArticleContent':
                    self.setStatusTex(IDS_DOWNLOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getArticleContent, self.getArticleContentCallback, True)(currSelIndex)
                elif type == 'ForFavItem':
                    self.setStatusTex(IDS_LOADING)
                    self.workThread = asynccall.AsyncMethod(self.host.getFavouriteItem, self.getFavouriteItemCallback, True)(currSelIndex)
                elif type == 'PerformCustomAction':
                    self.workThread = asynccall.AsyncMethod(self.host.performCustomAction, self.performCustomActionCallback, True)(privateData)
                elif type == 'MarkItemAsViewed':
                    self.workThread = asynccall.AsyncMethod(self.host.markItemAsViewed, self.markItemAsViewedCallback, True)(currSelIndex)
                else:
                    printDBG('requestListFromHost unknown list type: ' + type)
                self.showSpinner()
            except Exception:
                printExc('The current host crashed')
    # end requestListFromHost(self, type, currSelIndex = -1, privateData = ''):

    def startSearchProcedure(self, searchTypes):
        if config.plugins.iptvplayer.osk_remember_last_search.value:
            sts, prevPattern = CSearchHistoryHelper.loadLastPattern()
            if sts:
                self.searchPattern = prevPattern
        else:
            self.searchPattern = ''
        if searchTypes:
            self.session.openWithCallback(self.selectSearchTypeCallback, ChoiceBox, title=_("Search type"), list=searchTypes)
        else:
            self.searchType = None
            self.doSearchWithVirtualKeyboard()

    def selectSearchTypeCallback(self, ret=None):
        if ret:
            self.searchType = ret[1]
            self.doSearchWithVirtualKeyboard()
        else:
            pass

    def _resolveSuggestionsProvider(self):
        # !!! NON BLOCKING !!! the host's own provider is asked directly on
        # the host, so it must never block. Used for the keyboard's initial
        # provider and, via additionalParams['resolve_suggestions_provider'],
        # again when the suggestions settings change while the keyboard is
        # open. None: no suggestions ("Show suggestions" off, provider "None").
        if not config.plugins.iptvplayer.osk_allow_suggestions.value:
            return None
        suggestionsProvider = None
        try:
            if config.plugins.iptvplayer.osk_allow_host_suggestions.value and self.visible and not self.isInWorkThread():
                currSelIndex = self.getSelItem().itemIdx
                hRet = self.host.getSuggestionsProvider(currSelIndex)
                if hRet.status == RetHost.OK and hRet.value and hRet.value[0]:
                    suggestionsProvider = hRet.value[0]
        except Exception:
            printExc()

        if suggestionsProvider is None:
            providerAlias = config.plugins.iptvplayer.osk_default_suggestions.value
            if not providerAlias:
                if not self.groupObj:
                    self.groupObj = IPTVHostsGroups()
                if self.hostName in self.groupObj.PREDEFINED_HOSTS['moviesandseries']:
                    if self.hostName in self.groupObj.PREDEFINED_HOSTS['polish']:
                        providerAlias = 'filmweb'
                    elif self.hostName in self.groupObj.PREDEFINED_HOSTS['german']:
                        providerAlias = 'filmstarts'
                    else:
                        providerAlias = 'imdb'
                else:
                    providerAlias = 'google'

            if providerAlias == 'filmweb':
                from Plugins.Extensions.IPTVPlayer.suggestions.filmweb import SuggestionsProvider as filmweb_Provider
                suggestionsProvider = filmweb_Provider()
            elif providerAlias == 'imdb':
                from Plugins.Extensions.IPTVPlayer.suggestions.imdb import SuggestionsProvider as imdb_Provider
                suggestionsProvider = imdb_Provider()
            elif providerAlias == 'google':
                from Plugins.Extensions.IPTVPlayer.suggestions.google import SuggestionsProvider as google_Provider
                suggestionsProvider = google_Provider()
            elif providerAlias == 'bing':
                from Plugins.Extensions.IPTVPlayer.suggestions.bing import SuggestionsProvider as bing_Provider
                suggestionsProvider = bing_Provider()
            elif providerAlias == 'duckduckgo':
                from Plugins.Extensions.IPTVPlayer.suggestions.duckduckgo import SuggestionsProvider as duckduckgo_Provider
                suggestionsProvider = duckduckgo_Provider()
            elif providerAlias == 'filmstarts':
                from Plugins.Extensions.IPTVPlayer.suggestions.filmstarts import SuggestionsProvider as filmstarts_Provider
                suggestionsProvider = filmstarts_Provider()
        return suggestionsProvider

    def doSearchWithVirtualKeyboard(self):
        printDBG("doSearchWithVirtualKeyboard")
        caps = {}
        virtualKeyboard = GetVirtualKeyboard(caps)

        if caps.get('has_additional_params'):
            try:
                # is_search: the keyboard adds the text to its search history
                additionalParams = {'is_search': True}
                if caps.get('has_suggestions'):
                    suggestionsProvider = self._resolveSuggestionsProvider()
                    if suggestionsProvider:
                        from Plugins.Extensions.IPTVPlayer.components.e2ivksuggestion import AutocompleteSearch
                        additionalParams['autocomplete'] = AutocompleteSearch(suggestionsProvider)
                        # the keyboard lays out its suggestions panel once,
                        # when it opens with a provider - only then it can
                        # swap the provider live
                        additionalParams['resolve_suggestions_provider'] = self._resolveSuggestionsProvider

                self.session.openWithCallback(self.enterPatternCallBack, virtualKeyboard, title=(_("Your search entry")), text=self.searchPattern, additionalParams=additionalParams)
                return
            except Exception:
                printExc()
        self.session.openWithCallback(self.enterPatternCallBack, virtualKeyboard, title=(_("Your search entry")), text=self.searchPattern)

    def enterPatternCallBack(self, callback=None):
        if callback is not None and len(callback):
            self.searchPattern = callback
            if config.plugins.iptvplayer.osk_remember_last_search.value:
                CSearchHistoryHelper.saveLastPattern(self.searchPattern)
            self.requestListFromHost('ForSearch')

    def configCallback(self):
        # NeedInit is True until a setup ran in this session: only when the platform was changed
        # in the settings (setupversion cleared) or a new setup version is due
        if IPTVPlayerNeedInit() and config.plugins.iptvplayer.setupversion.value != SETUP_VERSION:
            self.session.openWithCallback(self.selectHost, IPTVSetupMainWidget, True)
        else:
            self.askUpdateAvailable(self.selectHost)

    def randomizePlayableItems(self, randomize=True):
        printDBG("randomizePlayableItems")
        self.stopAutoPlaySequencer()
        if self.visible and len(self.currList) > 1 and not self.isInWorkThread():
            randList = []
            for item in self.currList:
                if isinstance(item, CDisplayListItem) and self.isPlayableType(item.type):
                    randList.append(item)
            if randomize:
                random_shuffle(randList)
            reloadList = False
            if len(self.currList) == len(randList):
                randList.reverse()
                self.currList = randList
                reloadList = True
            elif len(randList) > 1:
                newList = []
                for item in self.currList:
                    if isinstance(item, CDisplayListItem) and self.isPlayableType(item.type):
                        newList.append(randList.pop())
                    else:
                        newList.append(item)
                reloadList = True
                self.currList = newList
            if reloadList:
                self["list"].setList([(x,) for x in self.currList])

    def reversePlayableItems(self):
        printDBG("reversePlayableItems")
        self.randomizePlayableItems(False)

    def reloadList(self, params):
        printDBG("reloadList")
        # a page CH- preset for a Jump row is used once - a host whose Jump did not take it must not pass it on
        iptvpaging.presetJumpPage(None)
        # suppresses _rememberHistorySelection() while the list below is being
        # (re)built and its selection moved around programmatically
        self._isLoadingList = True
        refresh = params['add_param'].get('refresh', 0)
        selIndex = params['add_param'].get('selIndex', -1)
        ret = params['ret']
        printDBG("> E2iPlayerWidget.reloadList refresh[%s], selIndex[%s]" % (refresh, selIndex))
        if 0 < refresh and -1 < selIndex:
            self.nextSelIndex = selIndex
        # ToDo: check ret.status if not OK do something :P
        if ret.status != RetHost.OK:
            printDBG("+ reloadList ret.status = %s" % ret.status)
            self.stopAutoPlaySequencer()

        self.canRandomizeList = False
        numPlayableItems = 0
        for idx in range(len(ret.value)):
            if isinstance(ret.value[idx], CDisplayListItem):
                ret.value[idx].itemIdx = idx
                if self.isPlayableType(ret.value[idx].type):
                    numPlayableItems += 1

        if numPlayableItems > 1:
            self.canRandomizeList = True

        self.currList = ret.value
        self._updateRowMarkers()
        self["list"].setList([(x,) for x in self.currList])

        # iconMenager
        iconList = []
        # fill icon List for icon manager
        # if an user whant to see icons
        if config.plugins.iptvplayer.showcover.value and self.iconMenager:
            for it in self.currList:
                if it.iconimage != '':
                    iconList.append(it.iconimage)

        if len(iconList):
            # List has been changed so clear old Queue
            self.iconMenager.clearDQueue()
            # a new list of icons should be downloaded
            self.iconMenager.addToDQueue(iconList)

        if self.categoryList and isinstance(self.categoryList[-1], CategoryPathEntry):
            previousPage = getattr(self.categoryList[-2], 'page', None) if 1 < len(self.categoryList) else None
            self.categoryList[-1].page, self.categoryList[-1].last, self.categoryList[-1].lastPage = ListPage(self.categoryList[-1], previousPage, self.currList)
        self.setHeaderText()
        if len(self.currList) <= 0:
            # one line per part, no empty line between them: the host's reason was the 4th line and fell off
            # the status box (2 lines high in most skins)
            lines = [_("No item to display. \nPress OK to refresh.\n").strip()]
            if ret.message and ret.message.strip():
                lines.append(ret.message.strip())
            lastErrorMsg = GetIPTVPlayerLastHostError()
            if lastErrorMsg != '':
                lines.append(lastHostErrorText(lastErrorMsg))
            lastExcMSG = getExcMSG(True)
            if isExceptionForUser(lastExcMSG, lastErrorMsg):
                lines.append(_('Last Exception error: "%s"') % lastExcMSG)

            self.setStatusTex("\n".join(lines))
            self["list"].hide()
        else:
            # restor previus selection
            if len(self.currList) > self.nextSelIndex:
                self["list"].moveToIndex(self.nextSelIndex)
            # else:
            # selection will not be change so manualy call
            self.changeBottomPanel()

            self.setStatusTex("")
            self["list"].show()
        self._isLoadingList = False
        self._restoreHistorySelection()
        self.updateDownloadButton()
        if 2 == refresh:
            self.autoPlaySequencerNext(False)
        elif 1 == refresh:
            self.autoPlaySequencerNext()
    # end reloadList(self, ret):

    def getCategoryPath(self, maxLen=0):
        return CategoryPath(self.hostTitle, self.categoryList, _('Page:'), _('Last'), maxLen)

    def setHeaderText(self):
        # the header is one line high: long names (a video title, a search phrase) are shortened until
        # the path fits, measured on the label so it works with every skin
        label = self["headertext"]
        for maxLen in (0, 60, 40, 25, 15):
            label.setText(self.getCategoryPath(maxLen))
            try:
                if label.instance.calculateSize().height() <= label.instance.size().height():
                    break
            except Exception:
                break

    def getRefreshedCurrList(self):
        currSelIndex = self["list"].getCurrentIndex()
        self.requestListFromHost('Refresh', currSelIndex)

    def getInitialList(self):
        self.nexSelIndex = 0
        self.prevSelList = []
        self.categoryList = []
        self.currList = []
        self.currItem = CDisplayListItem()
        self.favouritesCurrentGroupId = ''
        self.setHeaderText()
        self.requestListFromHost('Initial')

    def hideWindow(self):
        self.visible = False
        self.hide()

    def showWindow(self):
        self.visible = True
        self.show()

    def createSummary(self):
        return listSummaryIfWanted()

    def canByAddedToFavourites(self):
        try:
            favouritesHostActive = config.plugins.iptvplayer.hostfavourites.value
        except Exception:
            favouritesHostActive = False
        cItem = None
        index = -1
        # we need to check if fav is available
        if not self.isInWorkThread() and favouritesHostActive and self.visible:
            cItem = self.getSelItem()
            if None is not cItem and (cItem.isGoodForFavourites or cItem.type in self.hostFavTypes):
                index = self.getSelIndex()
            else:
                cItem = None
        return index, cItem

    def getFavouriteItemCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("handleFavouriteItemCallback", [thread, ret])

    def handleFavouriteItemCallback(self, ret):
        printDBG("E2iPlayerWidget.handleFavouriteItemCallback")
        self.setStatusTex("")
        self["list"].show()
        linkList = []
        if ret.status == RetHost.OK and \
           isinstance(ret.value, list) and \
            1 == len(ret.value) and isinstance(ret.value[0], CFavItem):
            favItem = ret.value[0]
            if CFavItem.RESOLVER_SELF == favItem.resolver:
                favItem.resolver = self.hostName
            if '' == favItem.hostName:
                favItem.hostName = self.hostName
            self.session.openWithCallback(self.refreshRowMarkers, IPTVFavouritesAddItemWidget, favItem)
        else:
            self.session.open(MessageBox, _("No valid links available."), type=MessageBox.TYPE_INFO, timeout=10)

    def _addRemoveFavouriteOption(self, options):
        # an item that is already in the favourites gets a "remove" entry right below "add" - it may
        # still be added to another group. Reads the favourites from disk, so only when MENU is pressed.
        try:
            addIdx = -1
            for idx in range(len(options)):
                if isinstance(options[idx].privateData, dict) and options[idx].privateData.get('e2i_menu_action') == 'ADD_FAV':
                    addIdx = idx
                    break
            index = self.canByAddedToFavourites()[0]
            if addIdx < 0 or index < 0:
                return
            # the same identity the star at the end of the row is looked up with (_updateRowMarkers)
            data = self.host.getFavouriteDataOfRow(index)
            if data is None:
                return
            itemInfo = {'host_name': self.hostName, 'resolver': self.hostName, 'data': data}
            found = self._findFavouriteItems(itemInfo)
            if found:
                groupNames = []
                for entry in found:  # (group id, group title, item index)
                    if entry[1] not in groupNames:
                        groupNames.append(entry[1])
                itemInfo['e2i_menu_action'] = 'REMOVE_FAV_HOST'
                options.insert(addIdx + 1, IPTVChoiceBoxItem(_("Remove from favourites") + ' (' + ', '.join(groupNames) + ')', "", itemInfo))
        except Exception:
            printExc()

    def _findFavouriteItems(self, itemInfo):
        helper = IPTVFavourites(GetFavouritesDir())
        if not helper.load():
            return []
        return helper.findItems(itemInfo['host_name'], itemInfo['resolver'], itemInfo['data'])

    def removeFavouriteOfHostItem(self, itemInfo, confirmed=False):
        if confirmed is False:
            return
        try:
            helper = IPTVFavourites(GetFavouritesDir())
            if not helper.load():
                self.session.open(MessageBox, _('Error loading favourites.'), type=MessageBox.TYPE_ERROR, timeout=5)
                return
            # again from the current files (they may have changed since the menu was built), highest index first
            found = helper.findItems(itemInfo['host_name'], itemInfo['resolver'], itemInfo['data'])
            if not found:
                self.session.open(MessageBox, _('Favourite item not found.'), type=MessageBox.TYPE_ERROR, timeout=5)
                return
            for entry in sorted(found, key=lambda entry: entry[2], reverse=True):  # (group id, group title, item index)
                helper.delGroupItem(entry[2], entry[0])
            if not helper.save():
                self.session.open(MessageBox, _('Error saving favourites.'), type=MessageBox.TYPE_ERROR, timeout=5)
            self.refreshRowMarkers()
        except Exception:
            printExc()
            self.session.open(MessageBox, _('Error deleting favourite item.'), type=MessageBox.TYPE_ERROR, timeout=5)

    def _getRowSource(self, idx, item):
        # (host name, url) an item of the current list is recognised by for the download marker
        # (tools/iptvdownloaded.py) - the same in the host's own list, in the favourites and inside a favourite.
        # The url comes from the host's own list: item.urlItems is replaced by the resolved links once
        # the links of the item were requested, so it differs between the moment of the download and a later listing.
        hostName = self.hostName
        url = ''
        try:
            if 'favourites' == self.hostName:
                favHost = self.host.host
                if favHost.isQuestMode():
                    hostName = favHost.getCurrentGuestHostName()
                    url = favHost.getCurrentGuestHost().getRowUrl(idx)
                elif 0 <= idx < len(favHost.currList):
                    params = favHost.currList[idx]
                    hostName = params.get('host') or hostName
                    url = params.get('fav_url', '')
            else:
                url = self.host.getRowUrl(idx)
        except Exception:
            printExc()
        return hostName, url

    def _updateRowMarkers(self):
        # sets the markers at the end of the rows of the current list: item is already in the
        # favourites, download state. Cheap: the favourites are read again only when they changed.
        try:
            favKeys = frozenset()
            if 'favourites' != self.hostName and config.plugins.iptvplayer.hostfavourites.value:
                favKeys = getFavouritesIdentityKeys(GetFavouritesDir())
            activeKeys = gDownloadManager.getActiveItemKeys() if None is not gDownloadManager else set()
            for idx in range(len(self.currList)):
                item = self.currList[idx]
                if not isinstance(item, CDisplayListItem):
                    continue
                # a host with favourites of its own (hostxxx: favourite sites) sets hostFavourite on the row
                item.isFavourite = bool(getattr(item, 'hostFavourite', False))
                item.downloadState = ''
                if favKeys and (item.isGoodForFavourites or item.type in self.hostFavTypes):
                    data = self.host.getFavouriteDataOfRow(idx)
                    if data is not None:
                        item.isFavourite = item.isFavourite or IPTVFavourites.getItemIdentityKey(self.hostName, self.hostName, data) in favKeys
                if self.isDownloadableType(item.type):
                    hostName, url = self._getRowSource(idx, item)
                    item.downloadState = iptvdownloaded.getState(iptvdownloaded.getItemKey(hostName, url, item.name), activeKeys)
        except Exception:
            printExc()

    def refreshRowMarkers(self, *args):
        # after something changed that the markers show (favourite added/removed, download queued)
        self._updateRowMarkers()
        try:
            self["list"].l.invalidate()
        except Exception:
            printExc()

    def _canDeleteFavourite(self):
        # inside a favourites group only a stored favourite can be removed - not the virtual
        # "newest videos" rows and not the lists of a guest host; the group list itself is unchanged
        favHost = getattr(self.host, 'host', None)
        if not self.favouritesCurrentGroupId or not hasattr(favHost, 'getGroupItemIdx'):
            return True
        return favHost.getGroupItemIdx(self.getSelIndex()) >= 0

    def menu_pressed(self):
        printDBG("E2iPlayerWidget.menu_pressed")
        # we have to be careful here as we will call method
        # directly from host
        options = []
        try:
            if self.visible and not self.isInWorkThread():
                try:
                    item = self.getSelItem()
                except Exception:
                    printExc()
                    item = None
                if None is not item:
                    currSelIndex = item.itemIdx  # self["list"].getCurrentIndex()
                else:
                    currSelIndex = -1
                hRet = self.host.getCustomActions(currSelIndex)
                if hRet.status == RetHost.OK and len(hRet.value):
                    for item in hRet.value:
                        if isinstance(item, IPTVChoiceBoxItem):
                            options.append(item)

                try:
                    if -1 < self.canByAddedToFavourites()[0]:
                        options.append(IPTVChoiceBoxItem(_("Add item to favourites"), "", {'e2i_menu_action': 'ADD_FAV'}))
                    elif 'favourites' == self.hostName and self._canDeleteFavourite():
                        options.append(IPTVChoiceBoxItem(_("Remove from favourites"), "", {'e2i_menu_action': 'DELETE_FAV'}))
                except Exception:
                    printExc()
                self._addRemoveFavouriteOption(options)
                try:
                    if self.canShowTrailer():
                        options.append(IPTVChoiceBoxItem(_("Trailer"), "", {'e2i_menu_action': 'TRAILER'}))
                        if gDownloadManager is not None:
                            options.append(IPTVChoiceBoxItem('%s (%s)' % (_("Trailer"), _("Download")), "", {'e2i_menu_action': 'TRAILER_DOWNLOAD'}))
                except Exception:
                    printExc()
            if len(options):
                self.stopAutoPlaySequencer()
                self.session.openWithCallback(self.requestCustomActionFromHost, IPTVChoiceBoxWidget, {'width': 600, 'current_idx': 0, 'title': _("Select action"), 'options': options})
        except Exception:
            printExc()

    def requestCustomActionFromHost(self, ret):
        printDBG("E2iPlayerWidget.requestCustomActionFromHost ret[%r]" % [ret])
        if isinstance(ret, IPTVChoiceBoxItem):
            menuAction = ret.privateData.get('e2i_menu_action') if isinstance(ret.privateData, dict) else None
            if menuAction == 'ADD_FAV':
                currSelIndex = self.canByAddedToFavourites()[0]
                self.requestListFromHost('ForFavItem', currSelIndex, '')
                return
            elif menuAction == 'TRAILER':
                self.startTrailer()
                return
            elif menuAction == 'TRAILER_DOWNLOAD':
                self.startTrailer(download=True)
                return
            elif menuAction == 'REMOVE_FAV_HOST':
                self.session.openWithCallback(boundFunction(self.removeFavouriteOfHostItem, ret.privateData), MessageBox, _('Definitely remove from favourites?'), type=MessageBox.TYPE_YESNO, timeout=10)
                return
            elif menuAction == 'DELETE_FAV':
                self.session.openWithCallback(self.deleteFavouriteItem, MessageBox, _('Definitely remove from favorites?'), type=MessageBox.TYPE_YESNO, timeout=10)
                return
            self.requestListFromHost('PerformCustomAction', -1, ret.privateData)

    def performCustomActionCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("handlePerformCustomActionCallback", [thread, ret])

    def handlePerformCustomActionCallback(self, ret):
        printDBG("E2iPlayerWidget.handlePerformCustomActionCallback")
        self.setStatusTex("")
        self["list"].show()
        linkList = []
        if ret.status == RetHost.OK and \
           isinstance(ret.value, list) and 1 == len(ret.value):
           self.yellow_pressed()
        elif ret.status == RetHost.ERROR and \
             isinstance(ret.value, list) and 1 == len(ret.value) and \
             isinstance(ret.value[0], basestring):
           self.session.open(MessageBox, ret.value[0], type=MessageBox.TYPE_ERROR)

    def markItemAsViewedCallback(self, thread, ret):
        asynccall.gMainFunctionsQueueTab[0].addToQueue("handleMarkItemAsViewedCallback", [thread, ret])

    def handleMarkItemAsViewedCallback(self, ret):
        printDBG("E2iPlayerWidget.handleMarkItemAsViewedCallback")
        self.setStatusTex("")
        self["list"].show()
        linkList = []
        if ret.status == RetHost.OK and \
           isinstance(ret.value, list) and 1 == len(ret.value) and 'refresh' in ret.value:
           self.getRefreshedCurrList()
        elif ret.status == RetHost.ERROR and \
             isinstance(ret.value, list) and 1 == len(ret.value) and \
             isinstance(ret.value[0], basestring):
           self.session.open(MessageBox, ret.value[0], type=MessageBox.TYPE_ERROR)
        else:
            self.checkAutoPlaySequencer()

    def checkBlacklistedImage(self):
        if self.checkWrongImage:
            self.checkWrongImage = False
            try:
                if os_path.isfile(GetExtensionsDir('/iPabUpdater/__init__.pyo')):
                    message = ["WARNING (phase 1/3)"]
                    message.append("Because of blocking part of functionality of the IPTVPlayer by http://ipab.tv/ developer your image was blacklisted.")
                    message.append("Please be also informed that users of http://ipab.tv/ will NOT get support, due to same reason.")
                    GetIPTVNotify().push('\n'.join(message), 'error', 120)
                elif os_path.isfile('/etc/bpversion'):
                    with open("/etc/bpversion") as file:
                        data = file.read(256)
                        if 'opendonki' in data.lower():
                            message = ["WARNING (phase 1/3)"]
                            message.append("Because of very bad behaviour of user @DirtyDonki your image was blacklisted.")
                            message.append("Please be also informed that users of https://vuplus-images.co.uk/ forum will NOT get support, due to same reason.")
                            GetIPTVNotify().push('\n'.join(message), 'error', 120)
            except:
                printExc()
# class E2iPlayerWidget
