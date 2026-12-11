# -*- coding: utf-8 -*-
#
#  IPTV download manager UI
#
#  $Id$
#
#
###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.components.ihost import ArticleContent
from Plugins.Extensions.IPTVPlayer.components.cover import SimpleAnimatedCover, Cover
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, GetIconDir, eConnectCallback
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import strwithmeta
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdh import DMHelper
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdownloadercreator import DownloaderCreator
from Plugins.Extensions.IPTVPlayer.components.cover import Cover, Cover3
from Plugins.Extensions.IPTVPlayer.libs.pCommon import DescribeImageFile
from Plugins.Extensions.IPTVPlayer.components.iconmenager import SaveInlinePicture, IconLogName
from Plugins.Extensions.IPTVPlayer.components import minitv
###################################################

###################################################
# FOREIGN import
###################################################
from Screens.Screen import Screen
from Screens.MessageBox import MessageBox
from enigma import getDesktop, eTimer, ePoint
from Components.ActionMap import ActionMap, HelpableActionMap
from Components.Label import Label
from Components.ScrollLabel import ScrollLabel
from Tools.Directories import fileExists
import os
from Tools.LoadPixmap import LoadPixmap
###################################################


class IPTVArticleRichVisualizer(Screen):
    MAX_RICH_DESC_ROW_NUM = 5

    def __prepareMiniTvSkin(self, layout):
        # MiniTV: a big zad window (image window frame and title bar) - title on top, description rows
        # and text on the left, the TV picture top right and the cover under it (no clock: the cover
        # needs the room). Real pixels of the desktop (minitv.px scales the HD numbers).
        px = minitv.px
        width, height, right = layout['width'], layout['height'], layout['contentRight']
        frameW, frameH = minitv.size(withClock=False)
        coverY = layout['frameY'] + frameH + px(10)
        # "Trailer" goes centred under the cover as in zad's own layout
        coverH = height - px(10) - coverY - (px(40) if self.withTrailer else 0)
        coverW = int(coverH * 236 / 357)
        coverX = layout['frameX'] + (frameW - coverW) // 2
        spinX, spinY = coverX + (coverW - 64) // 2, coverY + (coverH - 16) // 2
        skin = """
                    <screen name="IPTVArticleRichVisualizerWidget" position="%s" size="%d,%d" title="Info..." backgroundColor="#34111112" flags="wfNoBorder">
                        %s
                        <widget name="title" position="%d,%d"  zPosition="1" size="%d,%d"  font="Regular;%d" halign="center" valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#000E83F5" shadowColor="black" shadowOffset="-1,-1" />
                        <widget name="cover"     zPosition="1" position="%d,%d"  size="%d,%d" alphatest="blend" borderWidth="2" borderColor="white" backgroundColor="black" />
                        <widget name="spinner"   zPosition="3" position="%d,%d"  size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_1" zPosition="2" position="%d,%d"  size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_2" zPosition="2" position="%d,%d" size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_3" zPosition="2" position="%d,%d" size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_4" zPosition="2" position="%d,%d" size="16,16"   transparent="1"  alphatest="blend" />
                """ % (layout['position'], width, height, layout['xml'],
                       px(20), px(10), right - px(20), px(50), px(30),
                       coverX, coverY, coverW, coverH,
                       spinX, spinY, spinX, spinY, spinX + 16, spinY, spinX + 32, spinY, spinX + 48, spinY)
        self.richDesc['row_label_x'] = px(20)
        self.richDesc['row_label_w'] = px(190)
        self.richDesc['row_text_x'] = px(215)
        self.richDesc['row_text_w'] = right - px(215)
        self.richDesc['row_y'] = px(80)
        self.richDesc['row_h'] = px(30)
        y = self.richDesc['row_y']
        for idx in range(self.richDesc['rows_count']):
            skin += """<widget name="dsc_label_%d" noWrap="1" position="%d,%d"  zPosition="1" size="%d,%d"  font="Regular;%d" halign="right" valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#000E83F5" shadowColor="black" shadowOffset="-1,-1" />""" % (idx + 1, self.richDesc['row_label_x'], y, self.richDesc['row_label_w'], self.richDesc['row_h'], px(20))
            skin += """<widget name="dsc_text_%d"  noWrap="1" position="%d,%d"  zPosition="1" size="%d,%d"  font="Regular;%d" halign="left"  valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#00EFEFEF" shadowColor="black" shadowOffset="-1,-1" />""" % (idx + 1, self.richDesc['row_text_x'], y, self.richDesc['row_text_w'], self.richDesc['row_h'], px(20))
            y += self.richDesc['row_h']
        if y != self.richDesc['row_y']:
            y += self.richDesc['row_h']
        bottom = height - px(20)
        skin += """<widget name="text"        position="%d,%d" zPosition="1" size="%d,%d" font="Regular;%d" halign="left"  valign="top"      transparent="1" backgroundColor="transparent" foregroundColor="#00EFEFEF" />""" % (px(20), y, right - px(20), bottom - y, px(26))
        if self.richDesc['pages_count'] > 1:
            self.richDesc['page_item_size'] = 16
            self.richDesc['page_item_start_x'] = (right - self.richDesc['page_item_size'] * self.richDesc['pages_count']) // 2
            self.richDesc['page_item_start_y'] = self.richDesc['row_y'] - 20
            for idx in range(self.richDesc['pages_count']):
                pageItemX = self.richDesc['page_item_start_x'] + idx * self.richDesc['page_item_size']
                if 0 == idx:
                    skin += """<widget name="page_marker" zPosition="3" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />""" % (pageItemX, self.richDesc['page_item_start_y'], self.richDesc['page_item_size'], self.richDesc['page_item_size'])
                skin += """<ePixmap zPosition="2" position="%d,%d" size="%d,%d" pixmap="%s" transparent="1" alphatest="blend" />\n""" % (pageItemX, self.richDesc['page_item_start_y'], self.richDesc['page_item_size'], self.richDesc['page_item_size'], GetIconDir('radio_button_off.png'))
        if self.withTrailer:
            skin += """<widget name="key_blue" position="%d,%d" zPosition="2" size="%d,%d" valign="center" halign="center" font="Regular;%d" transparent="1" foregroundColor="blue" />""" % (coverX, coverY + coverH + px(6), coverW, px(32), px(24))
        skin += '</screen>'
        self.skin = skin
        self.skinName = "IPTVArticleRichVisualizerWidget"

    def __prepareSkin(self):
        miniTvLayout = minitv.layout(withClock=False)
        if miniTvLayout:
            return self.__prepareMiniTvSkin(miniTvLayout)
        skin = """
                    <screen name="IPTVArticleRichVisualizerWidget" position="center,center" size="1050,625" title="Info..." backgroundColor="#34111112">
                        <widget name="title" position="5,10"  zPosition="1" size="1040,70"  font="Regular;30" halign="center" valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#000E83F5" shadowColor="black" shadowOffset="-1,-1" />
                        <widget name="cover"     zPosition="1" position="10,110"  size="236,357" alphatest="blend" borderWidth="2" borderColor="white" backgroundColor="black" />
                        <widget name="spinner"   zPosition="3" position="98,232"  size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_1" zPosition="2" position="98,232"  size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_2" zPosition="2" position="114,232" size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_3" zPosition="2" position="130,232" size="16,16"   transparent="1"  alphatest="blend" />
                        <widget name="spinner_4" zPosition="2" position="146,232" size="16,16"   transparent="1"  alphatest="blend" />
                """
        # adds rows items
        self.richDesc['row_label_x'] = 260
        self.richDesc['row_label_w'] = 190
        self.richDesc['row_text_x'] = 455
        self.richDesc['row_text_w'] = 590
        self.richDesc['row_y'] = 110
        self.richDesc['row_h'] = 30

        y = self.richDesc['row_y']
        for idx in range(self.richDesc['rows_count']):
            skin += """<widget name="dsc_label_%d" noWrap="1" position="%d,%d"  zPosition="1" size="%d,%d"  font="Regular;20" halign="right" valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#000E83F5" shadowColor="black" shadowOffset="-1,-1" />""" % (idx + 1, self.richDesc['row_label_x'], y, self.richDesc['row_label_w'], self.richDesc['row_h'])
            skin += """<widget name="dsc_text_%d"  noWrap="1" position="%d,%d"  zPosition="1" size="%d,%d"  font="Regular;20" halign="left"  valign="center"   transparent="1" backgroundColor="transparent" foregroundColor="#00EFEFEF" shadowColor="black" shadowOffset="-1,-1" />""" % (idx + 1, self.richDesc['row_text_x'], y, self.richDesc['row_text_w'], self.richDesc['row_h'])
            y += self.richDesc['row_h']
        if y != self.richDesc['row_y']:
            y += self.richDesc['row_h']
        skin += """<widget name="text"        position="260,%d" zPosition="1" size="780,%d" font="Regular;26" halign="left"  valign="top"      transparent="1" backgroundColor="transparent" foregroundColor="#00EFEFEF" />""" % (y, 625 - y - 5)

        # adds pagination items
        if self.richDesc['pages_count'] > 1:
            x1 = self.richDesc['row_label_x']
            x2 = self.richDesc['row_text_x'] + self.richDesc['row_text_w'] - self.richDesc['row_label_x']

            self.richDesc['page_item_size'] = 16
            self.richDesc['page_item_start_x'] = x1 + (x2 - x1 - (self.richDesc['page_item_size'] * self.richDesc['pages_count'])) / 2
            self.richDesc['page_item_start_y'] = self.richDesc['row_y'] - 20

            for idx in range(self.richDesc['pages_count']):
                pageItemX = self.richDesc['page_item_start_x'] + idx * self.richDesc['page_item_size']
                if 0 == idx:
                    skin += """<widget name="page_marker" zPosition="3" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />""" % (pageItemX, self.richDesc['page_item_start_y'], self.richDesc['page_item_size'], self.richDesc['page_item_size'])
                skin += """<ePixmap zPosition="2" position="%d,%d" size="%d,%d" pixmap="%s" transparent="1" alphatest="blend" />\n""" % (pageItemX, self.richDesc['page_item_start_y'], self.richDesc['page_item_size'], self.richDesc['page_item_size'], GetIconDir('radio_button_off.png'))
        if self.withTrailer:
            # blue = "Trailer" (a film / series row of the list): closes with 'trailer', the list looks for it
            skin += """<widget name="key_blue" position="10,585" zPosition="2" size="236,32" valign="center" halign="center" font="Regular;24" transparent="1" foregroundColor="blue" />"""
        skin += '</screen>'
        self.skin = skin
        self.skinName = "IPTVArticleRichVisualizerWidget"

    def __init__(self, session, artItem, addParams):
        self.session = session
        self.artItem = artItem
        self.withTrailer = bool(addParams.get('trailer'))

        #############################################
        # calculate num of rich desc items and pages
        #############################################
        self.richDesc = {'items_count': 0, 'pages_count': 0, 'page': 0, 'avalable_params': []}
        try:
            if 'custom_items_list' in artItem.richDescParams:
                self.richDesc['custom_items_list'] = artItem.richDescParams['custom_items_list']
                self.richDesc['items_count'] = len(self.richDesc['custom_items_list'])
            else:
                for item in ArticleContent.RICH_DESC_PARAMS:
                    if item in artItem.richDescParams:
                        self.richDesc['items_count'] += 1
                        self.richDesc['avalable_params'].append(item)
                # yes I know, len(self.richDesc['avalable_params']) == self.richDesc['items_count']
        except Exception:
            printExc()

        self.richDesc['pages_count'] = int(self.richDesc['items_count'] / self.MAX_RICH_DESC_ROW_NUM)
        if self.richDesc['items_count'] % self.MAX_RICH_DESC_ROW_NUM > 0:
            self.richDesc['pages_count'] += 1
        if self.richDesc['items_count'] < self.MAX_RICH_DESC_ROW_NUM:
            self.richDesc['rows_count'] = self.richDesc['items_count']
        else:
            self.richDesc['rows_count'] = self.MAX_RICH_DESC_ROW_NUM
        #############################################

        self.__prepareSkin()
        Screen.__init__(self, session)

        for idx in range(self.richDesc['rows_count']):
            self["dsc_label_{0}".format(idx + 1)] = Label("")
            self["dsc_text_{0}".format(idx + 1)] = Label("")

        self["title"] = Label("")
        self["text"] = ScrollLabel(" ")
        self["page_marker"] = Cover3()
        #############################################
        # COVER
        #############################################
        self["cover"] = Cover()
        self.cover = {'src': '', 'downloader': None, 'files_to_remove': [], 'image_path': ''}
        # the red-X placeholder is on (or on its way) - a failing placeholder must not loop
        self.coverError = False
        try:
            self.cover['image_path'] = os.path.join(addParams['buffering_path'], '.iptv_buffering.jpg')
        except Exception:
            printExc()
        #############################################

        #############################################
        # SPINER
        #############################################
        try:
            for idx in range(5):
                spinnerName = "spinner"
                if idx:
                    spinnerName += '_%d' % idx
                self[spinnerName] = Cover3()
        except Exception:
            printExc()
        self.spinner = {}
        self.spinner["pixmap"] = [LoadPixmap(GetIconDir('radio_button_on.png')), LoadPixmap(GetIconDir('radio_button_off.png'))]
        # spinner timer
        self.spinner["timer"] = eTimer()
        self.spinner["timer_conn"] = eConnectCallback(self.spinner["timer"].timeout, self.updateSpinner)
        self.spinner["timer_interval"] = 200
        self.spinner["enabled"] = False
        #############################################

        self["actions"] = ActionMap(['IPTVAlternateVideoPlayer', 'MoviePlayerActions', 'MediaPlayerActions', 'WizardActions', 'DirectionActions'],
        {
            "ok": self.key_ok,
            "back": self.key_back,
            "left": self.key_left,
            "right": self.key_right,
            "up": self.key_up,
            "down": self.key_down,
        }, -1)

        if self.withTrailer:
            self["key_blue"] = Label(_("Trailer"))
            self["trailerActions"] = ActionMap(['ColorActions'], {"blue": self.key_trailer}, -1)

        self.onClose.append(self.__onClose)
        #self.onShow.append(self.onStart)
        self.onLayoutFinish.append(self.onStart)

    #end def __init__(self, session):

    def __del__(self):
        printDBG('IPTVArticleRichVisualizer.__del__ --------------------------------------')

    def __onClose(self):
        printDBG('IPTVArticleRichVisualizer.__onClose ------------------------------------')
        self.onClose.remove(self.__onClose)
        self.onEnd()
        self.hideSpinner()
        self.spinner["timer"] = None
        self.spinner["timer_conn"] = None

    def onStart(self):
        self.onLayoutFinish.remove(self.onStart)
        self.loadSpinner()
        self["page_marker"].setPixmap(self.spinner["pixmap"][0]) # the same png file is used by page_maker as spinner
        #self.setTitle(self.artItem.title)
        self["title"].setText(self.artItem.title)
        self.setText()
        self.setRichDesc()
        self.hideSpinner()
        self.loadCover()

    #############################################
    # COVER
    #############################################
    def loadCover(self):
        self["cover"].hide()
        if 0 == len(self.artItem.images):
            return
        self.cover['src'] = self.artItem.images[0].get('url', '')
        if self.cover['src'].startswith('file:///'):
            # LocalMedia's poster next to a download ("file:///hdd/movie/Film.jpg"): a picture on the box
            self.cover['src'] = self.cover['src'][7:]
        if self.cover['src'].startswith('data:image/'):
            self.loadInlineCover()
            return
        if self.cover['src'].startswith('/'):
            # a picture already on the box: decoded as it is, nothing to download
            if os.path.isfile(self.cover['src']) and -1 == self["cover"].decodePreparedCover(self.cover['src'], self.decodePictureEnd, ' '):
                printDBG("IPTVArticleRichVisualizer local cover can not be decoded [%s]" % self.cover['src'])
            return
        if not self.cover['src'].startswith('http'):
            return

        self.cover['downloader'] = DownloaderCreator(self.cover['src'])
        if self.cover['downloader']:
            self.cover['downloader'].isWorkingCorrectly(self.startDownloader)
        else:
            self.session.openWithCallback(self.close, MessageBox, _("Downloading cannot be started.\n Invalid URI[%s].") % self.cover['src'], type=MessageBox.TYPE_ERROR, timeout=10)

    def loadInlineCover(self):
        # an inline picture (data:image/...;base64,..., hostxxx SHOWCAMRIPS): written to a file, nothing to download;
        # WebP/AVIF is converted by decodePreparedCover in its worker thread, not here in the GUI thread
        if not self.cover['image_path']:
            return
        filePath = self._getDownloadFilePath()
        reason = SaveInlinePicture(self.cover['src'], filePath, prepare=False)
        if reason:
            self.showCoverError(reason)
        elif -1 == self["cover"].decodePreparedCover(filePath, self.decodePictureEnd, ' '):
            self.showCoverError("decoding can not be started, %s" % DescribeImageFile(filePath))

    def startDownloader(self, sts, reason):
        if sts:
            url, downloaderParams = DMHelper.getDownloaderParamFromUrl(self.cover['src'])
            self.cover['downloader'] .subscribeFor_Finish(self.downloaderEnd)
            self.cover['downloader'] .start(url, self._getDownloadFilePath(), downloaderParams)
            self.showSpinner()
        else:
            self.session.openWithCallback(self.close, MessageBox, _("Downloading cannot be started.\n Downloader [%s] not working properly.\n Status[%s]") % (self.cover['downloader'].getName(), reason.strip()), type=MessageBox.TYPE_ERROR, timeout=10)

    def _getDownloadFilePath(self):
        self.cover['files_to_remove'].append(self.cover['image_path'])
        return self.cover['image_path']

    def downloaderEnd(self, status):
        if None != self.cover['downloader']:
            if DMHelper.STS.DOWNLOADED == status:
                filePath = self._getDownloadFilePath()
                # gzip / WebP / AVIF by content - see Cover.decodePreparedCover
                if -1 != self["cover"].decodePreparedCover(filePath, self.decodePictureEnd, ' '):
                    return
                self.showCoverError("decoding can not be started, %s" % DescribeImageFile(filePath))
            else:
                self.showCoverError("download problem sts[%r]%s" % (status, self._downloaderError()))
        self.hideSpinner()

    def decodePictureEnd(self, ret={}):
        if None == ret.get('Pixmap', None):
            fileName = ret.get('FileName', self._getDownloadFilePath())
            if self.coverError:
                self.showCoverError("placeholder can not be shown: %s" % fileName)
            else:
                self.showCoverError("can not be shown, %s" % DescribeImageFile(fileName))
        else:
            self["cover"].updatePixmap(ret.get('Pixmap', None), ret.get('FileName', self._getDownloadFilePath()))
            self["cover"].show()
        self.hideSpinner()

    def _downloaderError(self):
        # the tool's own error (e.g. wget "code[4] Network failure.") for the log line of the red X
        try:
            code, desc = self.cover['downloader'].getLastError()
            if code is not None:
                return " %s code[%r] %s" % (self.cover['downloader'].getName(), code, desc)
        except Exception:
            printExc()
        return ''

    def showCoverError(self, reason):
        # the item has a cover but it failed (dead link, broken file, a format this box can't show): a red X in
        # the cover area instead of an error box that closed the whole INFO view. No cover at all stays empty.
        printDBG("IPTVArticleRichVisualizer cover %s - url[%s]" % (reason, IconLogName(self.cover['src'])))
        if self.coverError:
            return
        self.coverError = True
        self["cover"].decodeErrorCover(self.decodePictureEnd, ' ')

    def onEnd(self):
        if self.cover['downloader']:
            self.cover['downloader'].unsubscribeFor_Finish(self.downloaderEnd)
            downloader = self.cover['downloader']
            self.downloader = None
            downloader.terminate()
            downloader = None

        for filePath in self.cover['files_to_remove']:
            if fileExists(filePath):
                try:
                    os.remove(filePath)
                except Exception:
                    printDBG('Problem with removing old buffering file')
    #################################################

    #######################################################################
    # SPINER
    #######################################################################
    def loadSpinner(self):
        try:
            if "spinner" in self:
                self["spinner"].setPixmap(self.spinner["pixmap"][0])
                for idx in range(4):
                    spinnerName = 'spinner_%d' % (idx + 1)
                    self[spinnerName].setPixmap(self.spinner["pixmap"][1])
        except Exception:
            printExc()

    def showSpinner(self):
        if None != self.spinner["timer"]:
            self._setSpinnerVisibility(True)
            self.spinner["timer"].start(self.spinner["timer_interval"], True)

    def hideSpinner(self):
        self._setSpinnerVisibility(False)

    def _setSpinnerVisibility(self, visible=True):
        self.spinner["enabled"] = visible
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
            if self.spinner["enabled"]:
                if "spinner" in self:
                    x, y = self["spinner"].getPosition()
                    x += self["spinner"].getWidth()
                    if x > self["spinner_4"].getPosition()[0]:
                        x = self["spinner_1"].getPosition()[0]
                    self["spinner"].setPosition(x, y)
                if None != self.spinner["timer"]:
                    self.spinner["timer"].start(self.spinner["timer_interval"], True)
                    return
            self.hideSpinner()
        except Exception:
            printExc()
    #######################################################################

    #######################################################################
    # RICH DESC HANDLING
    #######################################################################
    def setText(self):
        self["text"].setText(self.artItem.text.replace('[/br]', '\n'))

    def setRichDesc(self):
        printDBG("IPTVArticleRichVisualizer.setRichDesc")
        if 0 == self.richDesc['items_count']:
            return
        firstIdx = self.richDesc['rows_count'] * self.richDesc['page']
        if firstIdx >= self.richDesc['items_count']:
            return

        printDBG("IPTVArticleRichVisualizer.setRichDesc firstIdx[%d]" % firstIdx)
        try:
            if 'custom_items_list' in self.richDesc:
                params = self.richDesc['custom_items_list'][firstIdx:]
                for idx in range(self.richDesc['rows_count']):
                    if idx < len(params):
                        label = str(params[idx][0])
                        text = str(params[idx][1])
                    else:
                        label = " "
                        text = " "
                    self["dsc_label_{0}".format(idx + 1)].setText(label)
                    self["dsc_text_{0}".format(idx + 1)].setText(text)
            else:
                params = self.richDesc['avalable_params'][firstIdx:]
                for idx in range(self.richDesc['rows_count']):
                    if idx < len(params):
                        label = _(ArticleContent.RICH_DESC_LABELS[params[idx]]) # we call _() to translate label
                        text = self.artItem.richDescParams[params[idx]]
                    else:
                        label = " "
                        text = " "
                    self["dsc_label_{0}".format(idx + 1)].setText(label)
                    self["dsc_text_{0}".format(idx + 1)].setText(text)
        except Exception:
            printExc()

    def newPage(self, page):
        if page != self.richDesc['page'] and 'page_item_start_x' in self.richDesc and 'page_item_start_y' in self.richDesc:
            self.richDesc['page'] = page
            self.setRichDesc()

            x = int(self.richDesc['page_item_start_x'] + page * self.richDesc['page_item_size'])
            y = int(self.richDesc['page_item_start_y'])
            self["page_marker"].instance.move(ePoint(x, y))

    def nextRichDescPage(self):
        page = self.richDesc['page']
        page += 1
        if page >= self.richDesc['pages_count']:
            page = 0
        self.newPage(page)

    def prevRichDescPage(self):
        page = self.richDesc['page']
        page -= 1
        if page < 0:
            page = self.richDesc['pages_count'] - 1
        self.newPage(page)

    #######################################################################

    def key_ok(self):
        self.showSpinner()
        pass

    def key_back(self):
        self.close()

    def key_trailer(self):
        self.close('trailer')

    def key_left(self):
        self.prevRichDescPage()

    def key_right(self):
        self.nextRichDescPage()

    def key_up(self):
        self["text"].pageUp()

    def key_down(self):
        self["text"].pageDown()
