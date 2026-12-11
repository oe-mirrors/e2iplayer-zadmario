# -*- coding: utf-8 -*-
#
#  Konfigurator dla iptv 2013
#  autorzy: j00zek, samsamsam
#
###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc
from Plugins.Extensions.IPTVPlayer.components.iptvdirbrowser import IPTVDirectorySelectorWidget, IPTVFileSelectorWidget
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _
from Plugins.Extensions.IPTVPlayer.components.e2ivkselector import GetVirtualKeyboard, GetNumericKeyboard
from Plugins.Extensions.IPTVPlayer.components.iptvlcd import setupSummaryIfWanted
from Plugins.Extensions.IPTVPlayer.components import minitv
###################################################
from Plugins.Extensions.IPTVPlayer.p2p3.pVer import isPY2
if not isPY2():
    basestring = str
###################################################
# FOREIGN import
###################################################
import re
from enigma import getDesktop, eListbox

from Screens.MessageBox import MessageBox
from Screens.Screen import Screen

from Components.ActionMap import ActionMap
from Components.Label import Label
from Components.config import ConfigDirectory, ConfigText, ConfigPassword, ConfigBoolean, ConfigSelection, ConfigInteger, configfile
from Components.ConfigList import ConfigListScreen
from Tools.BoundFunction import boundFunction
###################################################
COLORS_DEFINITONS = [("#000000", _("black")), ("#C0C0C0", _("silver")), ("#808080", _("gray")), ("#FFFFFF", _("white")), ("#800000", _("maroon")), ("#FF0000", _("red")), ("#800080", _("purple")), ("#FF00FF", _("fuchsia")),
                     ("#008000", _("green")), ("#00FF00", _("lime")), ("#808000", _("olive")), ("#FFFF00", _("yellow")), ("#000080", _("navy")), ("#0000FF", _("blue")), ("#008080", _("teal")), ("#00FFFF", _("aqua"))]


class ConfigIPTVFileSelection(ConfigDirectory):
    def __init__(self, ignoreCase=True, fileMatch=None, default="", visible_width=60):
        self.fileMatch = fileMatch
        self.ignoreCase = ignoreCase
        ConfigDirectory.__init__(self, default, visible_width)


class ConfigBaseWidget(Screen, ConfigListScreen):
    screenwidth = getDesktop(0).size().width()
    if screenwidth == 1920:
        width = 920
        height = 860
        font = 28
        listFont = 27
        itemHeight = 38
    elif screenwidth == 1280:
        width = 720
        height = 600
        font = 22
        listFont = 20
        itemHeight = 28
    else:
        width = 620
        height = 440
        font = 22
        listFont = 18
        itemHeight = 26

    # own font/itemHeight for the list: without them the image skin's
    # SetupList values apply, and on some skins (OpenATV FHD) the row is
    # lower than the font, which cuts off g, p, y...
    # DreamOS: eListbox has no setFont, a font attribute crashes the skin
    if hasattr(eListbox, 'setFont'):
        listAttrs = 'itemHeight="%d" font="Regular;%d"' % (itemHeight, listFont)
    else:
        listAttrs = ''
    skin = """
        <screen position="center,center" size="%d,%d" title="" backgroundColor="#34111112">
            <widget name="config"    position="10,50" size="%d,%s" %s zPosition="1" transparent="1" scrollbarMode="showOnDemand" enableWrapAround="1" />
            <widget name="key_red"   position="10,10" zPosition="2" size="%d,35" valign="center" halign="left"   font="Regular;%d" transparent="1" foregroundColor="red" />
            <widget name="key_ok"    position="10,10" zPosition="2" size="%d,35" valign="center" halign="center" font="Regular;%d" transparent="1" foregroundColor="white" />
            <widget name="key_green" position="10,10" zPosition="2" size="%d,35" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />

            <widget name="key_blue"    position="0,0" zPosition="2" size="%d,35" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />
            <widget name="key_yellow"  position="0,0" zPosition="2" size="%d,35" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />
        </screen>""" % (width, height,
                        width - 20, height - 80, listAttrs,
                        width - 20, font,
                        width - 20, font,
                        width - 20, font,
                        width - 20, font,
                        width - 20, font)

    @staticmethod
    def _miniTvSkin(layout):
        # MiniTV: a big zad window (image window frame and title bar), the keys on top and the list
        # on the left as usual, the TV picture with the clock top right (components/minitv.py)
        px = minitv.px
        font, listFont, itemHeight = {1.0: (22, 20, 28), 1.5: (28, 27, 38), 2.0: (37, 36, 50)}[minitv.scale()]
        if hasattr(eListbox, 'setFont'):
            listAttrs = 'itemHeight="%d" font="Regular;%d"' % (itemHeight, listFont)
        else:
            listAttrs = ''
        left, right = px(10), layout['contentRight']
        listY = px(50)
        return """
        <screen position="%s" size="%d,%d" title="" backgroundColor="#34111112" flags="wfNoBorder">
            <widget name="config"    position="%d,%d" size="%d,%d" %s zPosition="1" transparent="1" scrollbarMode="showOnDemand" enableWrapAround="1" />
            <widget name="key_red"   position="%d,%d" zPosition="2" size="%d,%d" valign="center" halign="left"   font="Regular;%d" transparent="1" foregroundColor="red" />
            <widget name="key_ok"    position="%d,%d" zPosition="2" size="%d,%d" valign="center" halign="center" font="Regular;%d" transparent="1" foregroundColor="white" />
            <widget name="key_green" position="%d,%d" zPosition="2" size="%d,%d" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />
            <widget name="key_blue"    position="0,0" zPosition="2" size="%d,%d" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />
            <widget name="key_yellow"  position="0,0" zPosition="2" size="%d,%d" valign="center" halign="right"  font="Regular;%d" transparent="1" foregroundColor="green" />
            %s
        </screen>""" % (
            layout['position'], layout['width'], layout['height'],
            left, listY, right - left, layout['height'] - listY - px(10), listAttrs,
            left, px(10), right - left, px(35), font,
            left, px(10), right - left, px(35), font,
            left, px(10), right - left, px(35), font,
            right - left, px(35), font,
            right - left, px(35), font,
            layout['xml'])

    def __init__(self, session):
        printDBG("ConfigBaseWidget.__init__ -------------------------------")
        miniTvLayout = minitv.layout()
        if miniTvLayout:
            self.skin = self._miniTvSkin(miniTvLayout)
        Screen.__init__(self, session)

        self.onChangedEntry = []
        self.list = []
        ConfigListScreen.__init__(self, self.list, session=session, on_change=self.changedEntry)
        self.setup_title = (_("E2iPlayer - settings"))

        self["key_green"] = Label(_("Save"))
        self["key_ok"] = Label(_(" "))
        self["key_red"] = Label(_("Cancel"))

        self["key_blue"] = Label()
        self["key_yellow"] = Label()
        self["key_blue"].hide()
        self["key_yellow"].hide()

        self["actions"] = ActionMap(["SetupActions", "ColorActions", "WizardActions", "ListboxActions", "IPTVPlayerListActions"],
            {
                "cancel": self.keyExit,
                "green": self.keySave,
                "ok": self.keyOK,
                "red": self.keyCancel,
                "yellow": self.keyYellow,
                "blue": self.keyBlue,
                "menu": self.keyMenu,

                "up": self.keyUp,
                "down": self.keyDown,
                "moveUp": self.keyUp,
                "moveDown": self.keyDown,
                "moveTop": self.keyHome,
                "moveEnd": self.keyEnd,
                "home": self.keyHome,
                "end": self.keyEnd,
                "pageUp": self.keyPageUp,
                "pageDown": self.keyPageDown
            }, -2)

        self.onLayoutFinish.append(self.layoutFinished)
        self.onClose.append(self.__onClose)
        self.isOkEnabled = False
        self.hiddenOptionsSecretCode = ""

    def __del__(self):
        printDBG("ConfigBaseWidget.__del__ -------------------------------")

    def __onClose(self):
        printDBG("ConfigBaseWidget.__onClose -----------------------------")
        self.onClose.remove(self.__onClose)
        self.onLayoutFinish.remove(self.layoutFinished)
        if self.onSelectionChanged in self["config"].onSelectionChanged:
            self["config"].onSelectionChanged.remove(self.onSelectionChanged)

    def layoutFinished(self):
        self.setTitle(_("E2iPlayer - settings"))
        if not self.onSelectionChanged in self["config"].onSelectionChanged:
            self["config"].onSelectionChanged.append(self.onSelectionChanged)
        self.runSetup()

    def onSelectionChanged(self):
        self.isOkEnabled = self.isOkActive()
        self.isSelectable = self.isSelectableActive()
        self.setOKLabel()

    def isHiddenOptionsUnlocked(self):
        if "ybybyybb" == self.hiddenOptionsSecretCode:
            return True
        else:
            return False

    def setOKLabel(self):
        if self.isSelectable:
            labelText = "<  %s  >"
        else:
            labelText = "   %s   "
        if self.isOkEnabled:
            labelText = labelText % "OK"
        else:
            labelText = labelText % "  "
        self["key_ok"].setText(_(labelText))

    def isOkActive(self):
        if self["config"].getCurrent() is not None:
            currItem = self["config"].getCurrent()[1]
            if isinstance(currItem, ConfigText) or isinstance(currItem, ConfigPassword):
                try:
                    # I really do not like this "help screen" NumericalTextInputHelpDialog which cover others options
                    # it is much easier to type text with VK after OK press, but maybe option need to be added to allow user to have this "help"
                    currItem.help_window.hide()
                except Exception:
                    pass
                return True
            if isinstance(currItem, ConfigInteger) and GetNumericKeyboard() is not None:
                return True
        return False

    def isSelectableActive(self):
        if self["config"].getCurrent() is not None:
            currItem = self["config"].getCurrent()[1]
            if currItem and isinstance(currItem, ConfigSelection) or isinstance(currItem, ConfigBoolean):
                return True
        return False

    def runSetup(self):
        self["config"].list = self.list
        self["config"].setList(self.list)

    def isChanged(self):
        bChanged = False
        for item in self["config"].list:
            if len(item) > 1 and item[1].isChanged():
                bChanged = True
                break
        printDBG("ConfigMenu.isChanged bChanged[%r]" % bChanged)
        return bChanged

    def getMessageAfterSave(self):
        return ''

    def getMessageBeforeClose(self):
        return ''

    def askForSave(self, callbackYesFun, callBackNoFun):
        self.session.openWithCallback(boundFunction(self.saveOrCancelChanges, callbackYesFun, callBackNoFun), MessageBox, text=_('Save changes?'), type=MessageBox.TYPE_YESNO)
        return

    def saveOrCancelChanges(self, callbackFun=None, failCallBackFun=None, answer=None):
        if answer:
            self.save()
            if callbackFun:
                callbackFun()
        else:
            self.cancel()
            if failCallBackFun:
                failCallBackFun()

    def keySave(self):
        self.saveAndClose()

    def saveOrCancel(self, operation="save"):
        for item in self["config"].list:
            if len(item) > 1:
                if "save" == operation:
                    item[1].save()
                else:
                    item[1].cancel()
        if "save" == operation:
            configfile.save()

    def save(self):
        self.saveOrCancel("save")

    def cancel(self):
        self.saveOrCancel("cancel")
        self.runSetup()

    def saveAndClose(self):
        self.save()
        self.performCloseWithMessage(True)

    def performCloseWithMessage(self, afterSave=True):
        if afterSave:
            message = self.getMessageAfterSave()
        else:
            message = self.getMessageBeforeClose()
        if message == '':
            self.close()
        else:
            self.session.openWithCallback(self.closeAfterMessage, MessageBox, text=message, type=MessageBox.TYPE_INFO)

    def closeAfterMessage(self, arg=None):
        self.close()

    def cancelAndClose(self):
        self.cancel()
        self.performCloseWithMessage()

    def keyOK(self):
        if not self.isOkEnabled:
            return

        curIndex = self["config"].getCurrentIndex()
        currItem = self["config"].list[curIndex][1]

        if isinstance(currItem, ConfigIPTVFileSelection):
            def SetFilePathCallBack(curIndex, newPath):
                if None != newPath:
                    self["config"].list[curIndex][1].value = newPath
            try:
                if None != currItem.fileMatch:
                    if currItem.ignoreCase:
                        fileMatch = re.compile(currItem.fileMatch, re.IGNORECASE)
                    else:
                        fileMatch = re.compile(currItem.fileMatch)
                else:
                    fileMatch = None
            except Exception:
                printExc()
                return
            self.session.openWithCallback(boundFunction(SetFilePathCallBack, curIndex), IPTVFileSelectorWidget, currItem.value, _('Select the file'), fileMatch)
            return

        elif isinstance(currItem, ConfigDirectory):
            def SetDirPathCallBack(curIndex, newPath):
                if None != newPath:
                    self["config"].list[curIndex][1].value = newPath
            self.session.openWithCallback(boundFunction(SetDirPathCallBack, curIndex), IPTVDirectorySelectorWidget, currDir=currItem.value, title=_('Select the directory'))
            return
        elif isinstance(currItem, ConfigText):
            def VirtualKeyBoardCallBack(curIndex, newTxt):
                if isinstance(newTxt, basestring):
                    self["config"].list[curIndex][1].value = newTxt
            try:
                # we need hide NumericalTextInputHelpDialog before
                self["config"].list[curIndex][1].help_window.hide()
            except Exception:
                printExc()
            self.session.openWithCallback(boundFunction(VirtualKeyBoardCallBack, curIndex), GetVirtualKeyboard(), title=(_("Enter a value")), text=currItem.value)
            return
        elif isinstance(currItem, ConfigInteger) and GetNumericKeyboard() is not None:
            # the number keys still type straight into the row as before,
            # OK additionally opens the numeric keypad (unless switched off)
            try:
                minValue, maxValue = currItem.limits[0]
            except Exception:
                minValue, maxValue = None, None

            def NumericKeyBoardCallBack(curIndex, newTxt):
                if not newTxt:
                    return
                try:
                    value = int(newTxt)
                except (ValueError, TypeError):
                    return
                if minValue is not None:
                    value = max(minValue, min(maxValue, value))
                self["config"].list[curIndex][1].value = value
                self["config"].invalidateCurrent()
                # same follow-up as a value typed into the row itself
                # (ConfigListScreen's on_change), e.g. dependent rows
                self.changedEntry()
            title = self["config"].list[curIndex][0].strip() or _("Enter a value")
            self.session.openWithCallback(boundFunction(NumericKeyBoardCallBack, curIndex), GetNumericKeyboard(), title=title, text=str(currItem.value), additionalParams={'min_value': minValue, 'max_value': maxValue})
            return

        ConfigListScreen.keyOK(self)

    def keyExit(self):
        if self.isChanged():
            self.askForSave(self.saveAndClose, self.cancelAndClose)
        else:
            self.performCloseWithMessage()

    def keyCancel(self):
        self.cancelAndClose()

    def addHiddenOptionsSecretKey(self, key):
        # once unlocked the code stays, so paging with YELLOW/BLUE no longer
        # hides the options again; before that only the last 8 keys count,
        # so a wrong key does not block unlocking until the screen is reopened
        if not self.isHiddenOptionsUnlocked():
            self.hiddenOptionsSecretCode = (self.hiddenOptionsSecretCode + key)[-8:]

    def keyYellow(self):
        self.addHiddenOptionsSecretKey("y")
        self.runSetup()
        self.keyPageUp()

    def keyBlue(self):
        self.addHiddenOptionsSecretKey("b")
        self.runSetup()
        self.keyPageDown()

    def keyMenu(self): # hide/unhide hidden options
        if self.hiddenOptionsSecretCode == "ybybyybb":
            self.hiddenOptionsSecretCode = ""
        else:
            self.hiddenOptionsSecretCode = "ybybyybb"
        self.runSetup()

    def keyUp(self):
        if self["config"].instance is not None:
            self["config"].instance.moveSelection(self["config"].instance.moveUp)

    def keyDown(self):
        if self["config"].instance is not None:
            self["config"].instance.moveSelection(self["config"].instance.moveDown)

    def keyPageUp(self):
        if self["config"].instance is not None:
            self["config"].instance.moveSelection(self["config"].instance.pageUp)

    def keyPageDown(self):
        if self["config"].instance is not None:
            self["config"].instance.moveSelection(self["config"].instance.pageDown)

    def keyHome(self):
        pass

    def keyEnd(self):
        pass

    def keyLeft(self):
        ConfigListScreen.keyLeft(self)

    def keyRight(self):
        ConfigListScreen.keyRight(self)

    def getSubOptionsList(self):
        tab = []
        return tab

    def changeSubOptions(self):
        if self["config"].getCurrent()[1] in self.getSubOptionsList():
            self.runSetup()

    def changedEntry(self):
        self.changeSubOptions()
        for x in self.onChangedEntry:
            x()

    def createSummary(self):
        # Screen comes first in the bases, its createSummary (None) would win over ConfigListScreen's
        return setupSummaryIfWanted()

    # SetupSummary reads the marked setting through these; older images (VTI) only have them in their
    # own Setup screen, not in ConfigListScreen, and the display summary crashed the settings there
    def getCurrentEntry(self):
        current = self["config"].getCurrent()
        return current[0] if current else ""

    def getCurrentValue(self):
        current = self["config"].getCurrent()
        try:
            return str(current[1].getText()) if current else ""
        except (AttributeError, IndexError, TypeError):
            return ""
