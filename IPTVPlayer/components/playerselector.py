# -*- coding: utf-8 -*-
#  Player Selector
from Components.ActionMap import ActionMap
from Components.config import config
from Components.Label import Label
from enigma import ePoint, getDesktop
from Plugins.Extensions.IPTVPlayer.components.cover import Cover3
from Plugins.Extensions.IPTVPlayer.components import minitv
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import GetAvailableIconSize, GetIconDir, GetIPTVPlayerVerstion, printDBG, printExc
from Screens.ChoiceBox import ChoiceBox
from Screens.Screen import Screen
from Tools.LoadPixmap import LoadPixmap


class PlayerSelectorWidget(Screen):
    LAST_SELECTION = {}

    def __init__(self, session, inList, outList, numOfLockedItems=0, groupName="", groupObj=None):
        printDBG("PlayerSelectorWidget.__init__ --------------------------------")
        screenwidth = getDesktop(0).size().width()
        iconSize = GetAvailableIconSize()
        if len(inList) >= 30 and iconSize == 100 and screenwidth > 1100:
            numOfRow, numOfCol = 4, 8
        elif len(inList) > 16 and iconSize == 100:
            numOfRow, numOfCol = 4, 5
        elif len(inList) > 12 and iconSize == 100:
            numOfRow, numOfCol = 4, 4
        elif len(inList) > 9:
            numOfRow, numOfCol = 3, 4
        elif len(inList) > 6:
            numOfRow, numOfCol = 3, 3
        elif len(inList) > 3:
            numOfRow, numOfCol = 2, 3
        else:
            numOfRow, numOfCol = 1, 3
        try:
            confNumOfRow = int(config.plugins.iptvplayer.numOfRow.value)
            confNumOfCol = int(config.plugins.iptvplayer.numOfCol.value)
            # 0 - means AUTO
            if confNumOfRow > 0:
                numOfRow = confNumOfRow
            if confNumOfCol > 0:
                numOfCol = confNumOfCol
        except (ValueError, AttributeError):
            pass
        if screenwidth >= 1920:
            # the icon size stays the configured one (GetAvailableIconSize), also on FHD
            offsetCoverX, offsetCoverY = 38, 120
            font = 36
        else:
            font = 26
            offsetCoverX, offsetCoverY = 25, 80
        markerWidth = 45 + iconSize
        markerHeight = 45 + iconSize
        disWidth = int(iconSize / 4)
        disHeight = int(iconSize / 4)
        # the window has to fit the screen: fixed rows/columns with big icons made it larger (HD with
        # 135 icons: 4 rows 744 high, 8 columns 1361 wide) - cut down, the rest goes on more pages.
        # 60 x 120 left for the image skin's window frame and title bar.
        desktop = getDesktop(0).size()
        numOfCol = max(1, min(numOfCol, int((desktop.width() - 60 - 2 * offsetCoverX + disWidth) / (iconSize + disWidth))))
        numOfRow = max(1, min(numOfRow, int((desktop.height() - 120 - offsetCoverY - offsetCoverX + disHeight) / (iconSize + disHeight))))
        # MiniTV: a full-screen window (components/minitv.py), the grid left of the TV frame column on
        # the right - columns and rows cut down so it fits (more pages instead), the grid centred in
        # its area
        miniTv = minitv.layout()
        if miniTv:
            stepX, stepY = iconSize + disWidth, iconSize + disHeight
            areaW = miniTv['contentRight']
            maxCols = max(1, int((areaW - 2 * offsetCoverX + disWidth) / stepX))
            maxRows = max(1, int((miniTv['height'] - offsetCoverY - offsetCoverX + disHeight) / stepY))
            numOfCol, numOfRow = min(numOfCol, maxCols), min(numOfRow, maxRows)
            gridW = offsetCoverX + stepX * numOfCol + offsetCoverX - disWidth
            offsetCoverX += max(0, (areaW - gridW) // 2)
        offsetMarkerX = int(offsetCoverX - (markerWidth - iconSize) / 2)
        offsetMarkerY = int(offsetCoverY - (markerHeight - iconSize) / 2)
        tmpX = iconSize + disWidth
        tmpY = iconSize + disHeight
        self.numOfRow = numOfRow
        self.numOfCol = numOfCol
        self.offsetCoverX = offsetCoverX
        self.offsetCoverY = offsetCoverY
        self.disWidth = disWidth
        self.disHeight = disHeight
        self.iconSize = iconSize
        self.markerWidth = markerWidth
        self.markerHeight = markerHeight
        self.inList = list(inList)
        self.currList = self.inList
        self.outList = outList
        self.groupName = groupName
        self.groupObj = groupObj
        self.numOfLockedItems = numOfLockedItems
        self.IconsSize = iconSize
        self.MarkerSize = self.IconsSize + 45
        self.lastSelection = PlayerSelectorWidget.LAST_SELECTION.get(self.groupName, 0)
        self.calcDisplayVariables()
        self.pageItemSize = 16
        if miniTv:
            self.pageItemStartX = int((miniTv['contentRight'] - self.numOfPages * self.pageItemSize) / 2)
            self.pageItemStartY = 40
            skin = """
            <screen name="PlayerSelectorWidget" position="%s" title="E2iPlayer %s" size="%d,%d" backgroundColor="#34111112" flags="wfNoBorder">
            %s
            <widget name="statustext" position="0,0" zPosition="1" size="%d,50" font="Regular;%d" halign="center" valign="center" transparent="1"/>
            <widget name="marker" zPosition="2" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />
            <widget name="page_marker" zPosition="3" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />
            <widget name="menu" zPosition="3" position="%d,10" size="70,30" transparent="1" alphatest="blend" />""" % (
                miniTv['position'], GetIPTVPlayerVerstion(), miniTv['width'], miniTv['height'],
                miniTv['xml'],
                miniTv['contentRight'], font,
                offsetMarkerX, offsetMarkerY, markerWidth, markerHeight,
                self.pageItemStartX, self.pageItemStartY, self.pageItemSize, self.pageItemSize,
                miniTv['contentRight'] - 70,
            )
        else:
            skin = None
        if skin is None:
            self.pageItemStartX = int((offsetCoverX + tmpX * numOfCol + offsetCoverX - disWidth - self.numOfPages * self.pageItemSize) / 2)
            self.pageItemStartY = 40
            skin = """
            <screen name="PlayerSelectorWidget" position="center,center" title="E2iPlayer %s" size="%d,%d" backgroundColor="#34111112">
            <widget name="statustext" position="0,0" zPosition="1" size="%d,50" font="Regular;%d" halign="center" valign="center" transparent="1"/>
            <widget name="marker" zPosition="2" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />
            <widget name="page_marker" zPosition="3" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />
            <widget name="menu" zPosition="3" position="%d,10" size="70,30" transparent="1" alphatest="blend" />""" % (
            GetIPTVPlayerVerstion(),
            offsetCoverX + tmpX * numOfCol + offsetCoverX - disWidth,
            offsetCoverY + tmpY * numOfRow + offsetCoverX - disHeight,
            offsetCoverX + tmpX * numOfCol + offsetCoverX - disWidth,
            font,
            offsetMarkerX,
            offsetMarkerY,
            markerWidth,
            markerHeight,
            self.pageItemStartX,
            self.pageItemStartY,
            self.pageItemSize,
            self.pageItemSize,
            offsetCoverX + tmpX * numOfCol + offsetCoverX - disWidth - 70,
        )
        for y in range(1, numOfRow + 1):
            for x in range(1, numOfCol + 1):
                skinCoverLine = """<widget name="cover_%s%s" zPosition="4" position="%d,%d" size="%d,%d" transparent="1" alphatest="blend" />""" % (x, y, (offsetCoverX + tmpX * (x - 1)), (offsetCoverY + tmpY * (y - 1)), iconSize, iconSize)
                skin += "\n" + skinCoverLine
        for pageItemOffset in range(self.numOfPages):
            pageItemX = self.pageItemStartX + pageItemOffset * self.pageItemSize
            skinCoverLine = """<ePixmap zPosition="2" position="%d,%d" size="%d,%d" pixmap="%s" transparent="1" alphatest="blend" />""" % (pageItemX, self.pageItemStartY, self.pageItemSize, self.pageItemSize, GetIconDir("radio_button_off.png"))
            skin += "\n" + skinCoverLine
        skin += "</screen>"
        self.skin = skin
        self.session = session
        Screen.__init__(self, session)
        self.session.nav.event.append(self.__event)
        self.onClose.append(self.__onClose)
        self.pixmapList = [LoadPixmap(GetIconDir("PlayerSelector/" + self.currList[idx][1] + "%i.png" % self.IconsSize)) for idx in range(0, self.numOfItems)]
        self.markerPixmap = LoadPixmap(GetIconDir("PlayerSelector/marker%i.png" % self.MarkerSize))
        self.markerPixmapSel = LoadPixmap(GetIconDir("PlayerSelector/markerSel%i.png" % self.MarkerSize))
        self.pageMarkerPixmap = LoadPixmap(GetIconDir("radio_button_on.png"))
        self.menuPixmap = LoadPixmap(GetIconDir("menu.png"))
        self["actions"] = ActionMap(["WizardActions", "DirectionActions", "ColorActions", "IPTVPlayerListActions"], {"ok": self.ok_pressed, "back": self.back_pressed, "left": self.keyLeft, "right": self.keyRight, "up": self.keyUp, "down": self.keyDown, "blue": self.keyBlue, "menu": self.keyMenu, "info": self.keyInfo}, -1)
        self["marker"] = Cover3()
        self["page_marker"] = Cover3()
        self["menu"] = Cover3()
        for y in range(1, self.numOfRow + 1):
            for x in range(1, self.numOfCol + 1):
                strIndex = "cover_%s%s" % (x, y)
                self[strIndex] = Cover3()
        self["statustext"] = Label(self.currList[0][0])
        self.onLayoutFinish.append(self.onStart)
        self.visible = True
        self.reorderingMode = False
        self.reorderingItemSelected = False

    def __del__(self):
        printDBG("PlayerSelectorWidget.__del__ --------------------------")

    def __onClose(self):
        self.session.nav.event.remove(self.__event)
        self.onClose.remove(self.__onClose)
        try:
            if self.reorderingMode and self.numOfLockedItems > 0:
                self.currList.extend(self.inList[len(self.inList) - self.numOfLockedItems:])
            if self.outList != self.currList:
                for item in self.currList:
                    self.outList.append(item)
        except Exception:
            printExc()
        idx = self.currLine * self.numOfCol + self.dispX
        printDBG(">>>>>>>>>>>>>>>>>>>>>>>>>>> __onClose idx[%s]" % idx)
        PlayerSelectorWidget.LAST_SELECTION[self.groupName] = idx

    # Calculate marker position Y
    def calcMarkerPosY(self):
        if self.currLine > (self.numOfLines - 1):
            self.currLine = 0
        elif self.currLine < 0:
            self.currLine = max(0, self.numOfLines - 1)
        # calculate new page number
        newPage = int(self.currLine / self.numOfRow)
        if newPage != self.currPage:
            self.currPage = newPage
            self.updateIcons()
        # calculate dispY pos
        self.dispY = self.currLine - self.currPage * self.numOfRow
        # if we are in last line dispX pos
        # must be also corrected
        if self.currLine == (self.numOfLines - 1):
            self.numItemsInLine = self.numOfItems - ((self.numOfLines - 1) * self.numOfCol)
            self.dispX = min(self.dispX, self.numItemsInLine - 1)

    # Calculate marker position X
    def calcMarkerPosX(self):
        if self.currLine == self.numOfLines - 1:
            # calculate num of item in last line
            self.numItemsInLine = self.numOfItems - ((self.numOfLines - 1) * self.numOfCol)
        else:
            self.numItemsInLine = self.numOfCol

        if self.dispX > (self.numItemsInLine - 1):
            self.dispX = 0
        elif self.dispX < 0:
            self.dispX = self.numItemsInLine - 1

    def onStart(self):
        self.onLayoutFinish.remove(self.onStart)
        self["marker"].setPixmap(self.markerPixmap)
        self["page_marker"].setPixmap(self.pageMarkerPixmap)
        self["menu"].setPixmap(self.menuPixmap)
        self.offsetCoverX = self["marker"].position[0] + (self.markerWidth - self.iconSize) / 2
        self.offsetCoverY = self["marker"].position[1] + (self.markerHeight - self.iconSize) / 2
        self.pageItemStartX = self["page_marker"].position[0]
        self.pageItemStartY = self["page_marker"].position[1]
        self.initDisplayList()

    def _dropMovedItem(self):
        # the entry picked up for moving stays where it is: a new position of the marker must not move the first one
        if self.reorderingItemSelected:
            self.reorderingItemSelected = False
            self["marker"].setPixmap(self.markerPixmap)

    def reInitDisplayList(self):
        self.lastSelection = self.currLine * self.numOfCol + self.dispX
        self.calcDisplayVariables()
        self.initDisplayList()

    def initDisplayList(self):
        self.updateIcons()
        self.setIdx(self.lastSelection)

    def calcDisplayVariables(self):
        # numbers of items in self.currList
        self.numOfItems = len(self.currList)
        if self.lastSelection >= self.numOfItems:
            self.lastSelection = self.numOfItems - 1
        # numbers of lines
        self.numOfLines = int(self.numOfItems / self.numOfCol)
        if self.numOfItems % self.numOfCol > 0:
            self.numOfLines += 1
        # numbers of pages
        self.numOfPages = int(self.numOfLines / self.numOfRow)
        if self.numOfLines % self.numOfRow > 0:
            self.numOfPages += 1
        self.currPage = 0
        self.currLine = 0
        self.dispX = 0
        self.dispY = 0

    def updateIconsList(self, rangeList):
        idx = int(self.currPage * (self.numOfCol * self.numOfRow))
        for y in range(1, self.numOfRow + 1):
            for x in range(1, self.numOfCol + 1):
                if idx >= rangeList[0] and idx <= rangeList[1]:
                    strIndex = "cover_%s%s" % (x, y)
                    printDBG("updateIconsList [%s]" % strIndex)
                    self[strIndex].setPixmap(self.pixmapList[idx])
                idx += 1

    def updateIcons(self):
        idx = int(self.currPage * (self.numOfCol * self.numOfRow))
        for y in range(1, self.numOfRow + 1):
            for x in range(1, self.numOfCol + 1):
                strIndex = "cover_%s%s" % (x, y)
                printDBG("updateIcon for self[%s]" % strIndex)
                if idx < self.numOfItems:
                    self[strIndex].setPixmap(self.pixmapList[idx])
                    self[strIndex].show()
                    idx += 1
                else:
                    self[strIndex].hide()
        x = self.pageItemStartX + self.currPage * self.pageItemSize
        y = self.pageItemStartY
        self["page_marker"].instance.move(ePoint(int(x), y))

    def setIdx(self, selIdx):
        selIdx = max(0, min(selIdx, self.numOfItems - 1))
        self.dispX = selIdx % self.numOfCol
        self.currLine = int(selIdx / self.numOfCol)
        self.calcMarkerPosX()
        self.calcMarkerPosY()
        self.moveMarker()

    def keyRight(self):
        prev_idx = self.currLine * self.numOfCol + self.dispX
        self.dispX += 1
        self.calcMarkerPosX()
        self.moveMarker(prev_idx)

    def keyLeft(self):
        prev_idx = self.currLine * self.numOfCol + self.dispX
        self.dispX -= 1
        self.calcMarkerPosX()
        self.moveMarker(prev_idx)

    def keyDown(self):
        prev_idx = self.currLine * self.numOfCol + self.dispX
        self.currLine += 1
        self.calcMarkerPosY()
        self.moveMarker(prev_idx)

    def keyUp(self):
        prev_idx = self.currLine * self.numOfCol + self.dispX
        self.currLine -= 1
        self.calcMarkerPosY()
        self.moveMarker(prev_idx)

    def moveMarker(self, prev_idx=0):
        if self.numOfItems <= 0:
            # the last entry was removed
            self.currPage = self.currLine = self.dispX = self.dispY = 0
            self["marker"].hide()
            self["statustext"].setText("")
            return
        new_idx = int(self.currLine * self.numOfCol + self.dispX)
        if self.reorderingItemSelected:
            if prev_idx != new_idx:
                prevHost = self.currList[prev_idx]
                prevPixmap = self.pixmapList[prev_idx]
                del self.currList[prev_idx]
                del self.pixmapList[prev_idx]

                self.currList.insert(new_idx, prevHost)
                self.pixmapList.insert(new_idx, prevPixmap)
                self.updateIconsList(sorted([prev_idx, new_idx]))
        # calculate position of image
        imgPosX = self.offsetCoverX + (self.iconSize + self.disWidth) * self.dispX
        imgPosY = self.offsetCoverY + (self.iconSize + self.disHeight) * self.dispY
        # calculate postion of marker for current image
        x = int(imgPosX - (self.markerWidth - self.iconSize) / 2)
        y = int(imgPosY - (self.markerHeight - self.iconSize) / 2)
        self["marker"].instance.move(ePoint(x, y))
        self["statustext"].setText(self.currList[new_idx][0])

    def getSelectedItem(self):
        printDBG(">> PlayerSelectorWidget.getSelectedItem")
        idx = self.currLine * self.numOfCol + self.dispX
        if idx < self.numOfItems:
            return self.currList[idx]
        return None

    def back_pressed(self):
        self.close(None)

    def ok_pressed(self):
        if self.reorderingMode:
            if self.numOfItems <= 0:
                return
            if self.reorderingItemSelected:
                self["marker"].setPixmap(self.markerPixmap)
                self.reorderingItemSelected = False
            else:
                self["marker"].setPixmap(self.markerPixmapSel)
                self.reorderingItemSelected = True
            return

        idx = int(self.currLine * self.numOfCol + self.dispX)
        PlayerSelectorWidget.LAST_SELECTION[self.groupName] = idx
        if idx < self.numOfItems:
            self.close(self.currList[idx])
        else:
            self.close(None)
        return

    def keyBlue(self):
        self.close((_("Download manager"), "IPTVDM"))

    def keyInfo(self):
        # INFO / EPG / HELP: the info screen on top of the host selection
        try:
            from Plugins.Extensions.IPTVPlayer.components.iptvplayerinfoview import OpenInfoView
            OpenInfoView(self.session)
        except Exception:
            printExc()

    def keyMenu(self):
        printDBG(">> PlayerSelectorWidget.keyMenu")
        options = []
        selItem = self.getSelectedItem()
        if self.groupObj is not None and selItem is not None and self.groupObj.getGroupsWithoutHost(selItem[1]):
            options.append((_("Add host %s to group") % selItem[0], "ADD_HOST_TO_GROUP"))
        if not self.reorderingMode and self.numOfItems - self.numOfLockedItems > 0:
            options.append((_("Enable reordering mode"), "CHANGE_REORDERING_MODE"))
        elif self.reorderingMode:
            options.append((_("Disable reordering mode"), "CHANGE_REORDERING_MODE"))
        options.append((_("Download manager"), "IPTVDM"))
        if self.groupName in ["selecthost", "all"]:
            options.append((_("Disable/Enable services"), "config_hosts"))
        if self.groupName in ["selectgroup"]:
            options.append((_("Disable/Enable groups"), "config_groups"))
        if self.groupName == "selecthost":
            pass
        elif self.groupName == "selectgroup":
            if selItem is not None and selItem[1] not in ["update", "config", "all"]:
                options.append((_('Hide "%s" group') % selItem[0], "DEL_ITEM"))
        elif selItem is not None and self.groupName not in ["all"]:
            options.append((_('Remove "%s" item') % selItem[0], "DEL_ITEM"))
        if options:
            self.session.openWithCallback(self.selectMenuCallback, ChoiceBox, title=_("Select option"), list=options)

    def selectMenuCallback(self, ret):
        printDBG(">> PlayerSelectorWidget.selectMenuCallback")
        if ret:
            ret = ret[1]
            if ret == "CHANGE_REORDERING_MODE":
                self.changeReorderingMode()
            elif ret == "IPTVDM":
                self.keyBlue()
            elif ret in ["config_hosts", "config_groups"]:
                self.close((_("Disable not used services"), ret))
            elif ret == "ADD_HOST_TO_GROUP":
                self.addHostToGroup()
            elif ret == "DEL_ITEM":
                idx = self.currLine * self.numOfCol + self.dispX
                if idx < self.numOfItems:
                    self._dropMovedItem()
                    del self.currList[idx]
                    del self.pixmapList[idx]
                    self.reInitDisplayList()

    def addHostToGroup(self):
        printDBG(">> PlayerSelectorWidget.addHostToGroup")
        selItem = self.getSelectedItem()
        groupsList = self.groupObj.getGroupsWithoutHost(selItem[1])
        options = []
        for item in groupsList:
            options.append((item.title, item.name))
        if options:
            self.session.openWithCallback(self.addHostToGroupCallback, ChoiceBox, title=_("Select group"), list=options)

    def addHostToGroupCallback(self, ret):
        if ret:
            ret = ret[1]
            selItem = self.getSelectedItem()
            self.groupObj.addHostToGroup(ret, selItem[1])

    def changeReorderingMode(self):
        printDBG(">> PlayerSelectorWidget.changeReorderingMode")
        if not self.reorderingMode and (self.numOfItems - self.numOfLockedItems) > 0:
            self.reorderingMode = True
            if self.numOfLockedItems > 0:
                self.currList = self.currList[: self.numOfLockedItems * -1]
                self.reInitDisplayList()
        else:
            self._dropMovedItem()
            self.reorderingMode = False
            if self.numOfLockedItems > 0:
                self.currList.extend(self.inList[len(self.inList) - self.numOfLockedItems:])
                self["marker"].show()
                self.reInitDisplayList()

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
