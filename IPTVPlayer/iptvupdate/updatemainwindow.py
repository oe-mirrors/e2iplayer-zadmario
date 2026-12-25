# -*- coding: utf-8 -*-
#
#  Update iptv main window
#


###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, mkdirs, rmtree, FreeSpace, formatBytes, iptv_system, \
                                                                   GetIPTVDMImgDir, GetIPTVPlayerVerstion, GetShortPythonVersion, GetTmpDir, \
                                                                   GetHostsList, GetEnabledHostsList, WriteTextFile, GITHUB_UPDATE_REPO, IsRealStoragePresent, \
                                                                   eConnectCallback
from Plugins.Extensions.IPTVPlayer.tools.iptvtypes import enum
from Plugins.Extensions.IPTVPlayer.iptvupdate.iptvlist import IPTVUpdateList
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdownloadercreator import UpdateDownloaderCreator
from Plugins.Extensions.IPTVPlayer.iptvdm.basedownloader import BaseDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.pwgetdownloader import PwgetDownloader
from Plugins.Extensions.IPTVPlayer.iptvdm.iptvdh import DMHelper
from Plugins.Extensions.IPTVPlayer.libs.pCommon import CParsingHelper

from Plugins.Extensions.IPTVPlayer.components.asynccall import AsyncMethod
from Plugins.Extensions.IPTVPlayer.components.articleview import ArticleView
from Plugins.Extensions.IPTVPlayer.components.ihost import ArticleContent
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _
###################################################
# FOREIGN import
###################################################
from Tools.Directories import fileExists
from Screens.MessageBox import MessageBox
from Screens.ChoiceBox import ChoiceBox
from Screens.Screen import Screen
from Components.config import config
from Components.ActionMap import ActionMap
from Components.Label import Label
from Tools.BoundFunction import boundFunction
from Tools.Directories import resolveFilename, SCOPE_PLUGINS
from enigma import eTimer

from os import path as os_path, listdir as os_listdir, access as os_access, W_OK
###################################################


KEEP_SCRIPT = 'iptvupdate/custom/keep_user_hosts.sh'


def isModKeepScript(path):
    # the keep_user_hosts.sh of a mod package: with each update it copies the mod's old plugin files (settings, host
    # selection, info window ...) and itself over the new ones - our own script only keeps files the new version lacks
    try:
        with open(path, 'rb') as f:
            return b'KEEP_FILES_FORCE' in f.read()
    except (IOError, OSError):
        return False


def getInstalledModScript():
    # path of the mod's script in the installed plugin, '' without one
    path = resolveFilename(SCOPE_PLUGINS, 'Extensions/IPTVPlayer/' + KEEP_SCRIPT)
    return path if isModKeepScript(path) else ''


class PyCurlUpdateDownloader(BaseDownloader):
    # an update file over pycurl, the HTTP stack of the hosts - when the box's wget fails at GitHub (an old wget
    # without TLS 1.2/SNI, a Busybox wget without https); the download runs in a plugin worker thread (AsyncMethod,
    # pycurl needs its thread data), its end is polled in the main thread
    def __init__(self):
        BaseDownloader.__init__(self)
        self.call = None
        self.result = {}
        self.timer = None
        self.timer_conn = None

    def getName(self):
        return "pycurl"

    def start(self, url, filePath, params={}):
        self.url = url
        self.filePath = filePath
        self.status = DMHelper.STS.DOWNLOADING
        result = self.result

        def download():
            from Plugins.Extensions.IPTVPlayer.libs.pCommon import common
            addParams = {'header': {'User-Agent': BaseDownloader.DOWNLOAD_PARAMS['User-Agent']}, 'return_data': False,
                         'ignore_http_code_ranges': [], 'timeout': 30}
            result.update(common().saveWebFileWithPyCurl(filePath, url, addParams))

        self.call = AsyncMethod(download)()
        self.timer = eTimer()
        self.timer_conn = eConnectCallback(self.timer.timeout, self._checkFinished)
        self.timer.start(200)
        self.onStart()
        return BaseDownloader.CODE_OK

    def _stopPolling(self):
        if self.timer:
            self.timer.stop()
        self.timer_conn = None
        self.timer = None
        self.call = None

    def _checkFinished(self):
        if self.call is None or self.call.isAlive():
            return
        self._stopPolling()
        self.updateStatistic()
        printDBG('PyCurlUpdateDownloader url[%s] result[%r] localFileSize[%d]' % (self.url, self.result, self.localFileSize))
        if self.result.get('sts') and 0 < self.localFileSize:
            self.status = DMHelper.STS.DOWNLOADED
        else:
            self.status = DMHelper.STS.ERROR
        self.onFinish()

    def _terminate(self):
        if DMHelper.STS.DOWNLOADING != self.status:
            return BaseDownloader.CODE_NOT_DOWNLOADING
        call = self.call
        self._stopPolling()
        if call:
            call.kill()
        self.status = DMHelper.STS.INTERRUPTED
        return BaseDownloader.CODE_OK


class IPTVUpdateWindow(Screen):

    skin = """
    <screen name="IPTVUpdateMainWindow" position="center,center" size="620,440" title="" >
            <widget name="sub_title"    position="10,10" zPosition="2" size="600,35"  valign="center" halign="left"   font="Regular;22" transparent="1" foregroundColor="white" />
            <widget name="list"         position="10,50" zPosition="1" size="600,380" enableWrapAround="1" transparent="1" scrollbarMode="showOnDemand" />
            <widget name="console"      position="40,200"   zPosition="2" size="540,80" valign="center" halign="center"   font="Regular;34" transparent="0" foregroundColor="white" backgroundColor="black"/>
    </screen>"""

    ICONS = ['iconwait1.png', 'iconwait2.png', 'iconwait3.png', 'icondone.png', 'iconerror.png', 'iconwarning.png', 'iconcancelled.png']
    ICON = enum(WAITING=0, PROCESSING=1, PROCESSING_NOT_BREAK=2, PROCESSED=3, ERROR=4, WARNING=5, CANCELLED=6)

    def __init__(self, session, updateObjImpl, autoStart=True):
        printDBG("IPTVUpdateMainWindow.__init__ -------------------------------")
        Screen.__init__(self, session)
        self.autoStart = autoStart

        self.updateObjImpl = updateObjImpl
        self.updateObjImpl.setStepFinishedCallBack(self.stepFinished)

        self.setup_title = self.updateObjImpl.getSetupTitle()
        self["sub_title"] = Label(_(" "))
        self["console"] = Label(_("> Press OK to start <"))
        self["actions"] = ActionMap(["SetupActions", "ColorActions"],
            {
                "cancel": self.keyExit,
                "ok": self.keyOK,
            }, -2)
        self.list = []
        self["list"] = IPTVUpdateList([GetIPTVDMImgDir(x) for x in IPTVUpdateWindow.ICONS])
        self.currStep = 0
        self.onShow.append(self.onStart)
        self.onClose.append(self.__onClose)
        self.status = None

        self.messages = {}
        self.messages['not_interrupt'] = _("During processing, please do not interrupt.")
        self.messages['please_wait'] = _("During processing, please wait.")
        self.messages['not_aborted'] = _("Step [%s] cannot be aborted. Please wait.")

    def __del__(self):
        printDBG("IPTVUpdateMainWindow.__del__ -------------------------------")

    def __onClose(self):
        printDBG("IPTVUpdateMainWindow.__onClose -----------------------------")
        self.updateObjImpl.setStepFinishedCallBack(None)
        self.updateObjImpl.terminate()
        self.onClose.remove(self.__onClose)
        self.updateObjImpl = None
        self.list = []
        self["list"].setList([])

    def onStart(self):
        self.onShow.remove(self.onStart)
        self.setTitle(self.updateObjImpl.getTitle())
        self["sub_title"].setText(self.updateObjImpl.getSubTitle())
        self["list"].setSelectionState(enabled=False)
        self.preparUpdateStepsList()
        if self.autoStart:
            self.doStart()
        else:
            self["console"].show()

    def doStart(self):
        if 0 < len(self.list):
            self.currStep = 0
            self.status = 'working'
            self.stepExecute()
            self["console"].hide()
        else:
            self["console"].setText(_("No steps to execute."))

    def reloadList(self):
        self["list"].hide()
        self["list"].setList([(x,) for x in self.list])
        self["list"].show()

    def keyOK(self):
        if not self.autoStart and None == self.status:
            self.doStart()
        else:
            currItem = self["list"].getCurrent()
            if self.status not in [None, 'working']:
                artItem = ArticleContent(title=currItem['title'], text=currItem['info'], images=[])
                self.session.open(ArticleView, artItem)

    def keyExit(self):
        if 'working' == self.status and not self.list[self.currStep].get('breakable', False):
            self.session.open(MessageBox, self.messages['not_aborted'], type=MessageBox.TYPE_INFO, timeout=5)
        else:
            self.close()

    def preparUpdateStepsList(self):
        self.list = self.updateObjImpl.getStepsList()
        self.reloadList()

    def stepExecute(self):
        self["list"].moveToIndex(self.currStep)
        if self.list[self.currStep].get('breakable', False):
            self.list[self.currStep].update({'info': self.messages['please_wait'], 'icon': self.ICON.PROCESSING})
        else:
            self.list[self.currStep].update({'info': self.messages['not_interrupt'], 'icon': self.ICON.PROCESSING_NOT_BREAK})
        self.reloadList()
        if self.updateObjImpl.isReadyToExecuteStep(self.currStep):
            self.list[self.currStep]['execFunction']()
        else:
            raise Exception("IPTVUpdateMainWindow.stepExecute seems that last step has not been finished.")

    def stepFinished(self, stsCode, msg):
        printDBG('IPTVUpdateMainWindow.stepFinished stsCode[%d], msg[%s]' % (stsCode, msg))
        nextStep = True
        if 0 != stsCode and self.list[self.currStep].get('repeatCount', 0) > 0:
            self.list[self.currStep]['repeatCount'] -= 1
            self.stepExecute()
            return

        if -1 == stsCode and not self.list[self.currStep]['ignoreError']:
            nextStep = False
            self.status = 'error'
            self.list[self.currStep].update({'info': msg, 'icon': self.ICON.ERROR})
            # cancel other steps
            currStep = self.currStep + 1
            while currStep < len(self.list):
                self.list[currStep].update({'info': _("Aborted"), 'icon': self.ICON.CANCELLED})
                currStep += 1
        elif 0 != stsCode:
            self.list[self.currStep].update({'info': msg, 'icon': self.ICON.WARNING})
        else:
            self.list[self.currStep].update({'info': msg, 'icon': self.ICON.PROCESSED})
        if nextStep:
            if self.currStep + 1 < len(self.list):
               self.currStep += 1
               self.stepExecute()
            else:
                self.status = 'done'
                if self.updateObjImpl.finalize():
                    self.close()
                    return
                else:
                    self["list"].setSelectionState(enabled=True)
        else:
            self.status = 'error'
            if self.updateObjImpl.finalize(False, msg):
                self.close()
                return
            else:
                self["list"].setSelectionState(enabled=True)
        self.reloadList()


class IUpdateObjectInterface():
    def __init__(self, session):
        printDBG("IUpdateObjectInterface.__init__ -------------------------------")

    def __del__(self):
        printDBG("IUpdateObjectInterface.__del__ -------------------------------")

    def getSetupTitle(self):
        return " "

    def getTitle(self):
        return _(" ")

    def getSubTitle(self):
        return _(" ")

    def finalize(self, success=True):
        return

    def terminate(self):
        return

    def getStepsList(self):
        return []

    def isReadyToExecuteStep(currStepIdx):
        return False

    def setStepFinishedCallBack(self, stepFinishedCallbackFun):
        self.stepFinishedHandler = stepFinishedCallbackFun

    def stepFinished(self, stsCode=-1, msg=''):
        if self.stepFinishedHandler:
            self.stepFinishedHandler(stsCode, msg)

    def createPath(self, path):
        sts = True
        msg = ''
        try:
            if not os_path.isdir(path) and not os_path.islink(path):
                if not mkdirs(path):
                    msg = _("The problem with creating a directory [%s].") % path
                    sts = False
        except Exception:
            printExc()
            msg = _("Problem with the directory [%s].") % path
            sts = False
        return sts, msg

    def checkForFreeSpace(self, dir, requairedSpace):
        sts = True
        msg = ''
        if not FreeSpace(dir, requairedSpace, 1):
            sts = False
            msg = _("There is no space in the directory [%s]\n Available[%s], required [%s].") % (dir, formatBytes(FreeSpace(dir, None, 1)), formatBytes(requairedSpace))
        return sts, msg


class UpdateMainAppImpl(IUpdateObjectInterface):
    VERSION_PATTERN = 'IPTV_VERSION\s?=\s?"([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)"'

    def __init__(self, session, allowTheSameVersion=False):
        printDBG("UpdateMainAppImpl.__init__ -------------------------------")
        self.session = session
        IUpdateObjectInterface.__init__(self, session)

        self.allowTheSameVersion = allowTheSameVersion
        self.setup_title = _("IPTVPlayer - update")
        self.tmpDir = GetTmpDir('iptv_update')
        self.ExtensionPath = resolveFilename(SCOPE_PLUGINS, 'Extensions/')
        self.ExtensionTmpPath = None

        self.terminating = False
        self.status = 'none'
        self.downloader = None
        self.cmd = None
        self.serversList = []
        self.gitlabList = {}
        self.currServIdx = 0

        self.sourceArchive = None
        self.destinationArchive = None
        # where the archive is unpacked: the folder for temporary data, or a disk when that one is too small
        self.unpackDir = None

        self.messages = {}
        self.messages['completed'] = _("Completed.")
        self.messages['problem_removal'] = _("Problem with the removal of the previous version.\nStatus[%d], outData[%s].")
        self.messages['problem_install'] = _("Problem with installing the new version.\nStatus[%d], outData[%s]")

        self.list = []

    def checkVersionFile(self, newVerPath):
        code = 0
        msg = _('Correct version.')

        newVerFile = os_path.join(newVerPath, 'version.py')
        if os_path.isfile(newVerFile):
            verPattern = self.VERSION_PATTERN
        else:
            newVerFile = os_path.join(newVerPath, 'version.pyo')
            verPattern = '([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)'

        try:
            # get new version
            with open(newVerFile, "r") as verFile:
                data = verFile.read()
            newVerNum = CParsingHelper.getSearchGroups(data, verPattern)[0]
            if newVerNum != self.serversList[self.currServIdx]['version']:
                code = -1
                msg = _("Wrong version. \n downloaded version [%s] is different from the requested [%s].") % (newVerNum, self.serversList[self.currServIdx]['version'])
        except Exception:
            printExc()
            code = -1
            msg = _("File [%s] reading failed.") % newVerFile
        return code, msg

    def doRestart(self, *args):
        try:
            try:
                from Screens.Standby import TryQuitMainloop
                self.session.openWithCallback(self.doRestartFailed, TryQuitMainloop, retvalue=3)
            except Exception:
                printExc()
                msgtxt = _("Please remember that you use this plugin at your own risk.")
                self.session.open(MessageBox, _("E2 GUI restart after IPTVPlayer update to version[%s].\n\n") % self.serversList[self.currServIdx]['version'] + msgtxt, type=MessageBox.TYPE_INFO, timeout=5)
                from enigma import quitMainloop
                quitMainloop(3)
        except Exception:
            printExc()
            self.doRestartFailed()

    def doRestartFailed(self, *args):
        # the new version is installed by now, only the GUI restart failed
        self.session.open(MessageBox, _("Restart GUI failed. \nPlease restart STB manually."), type=MessageBox.TYPE_INFO, timeout=5)

    #########################################################
    # INREFACE IMPLEMENTATION METHODS
    #########################################################
    def getSetupTitle(self):
        return _("IPTVPlayer - update")

    def getTitle(self):
        return _("IPTVPlayer - update")

    def getSubTitle(self):
        return _("Currently you have version [%s].") % GetIPTVPlayerVerstion()

    def finalize(self, success=True, errorMsg=""):
        if success:
            self.session.openWithCallback(self.doRestart, MessageBox, _("Update completed successfully. For the moment, the system will reboot."), type=MessageBox.TYPE_INFO, timeout=10)
            return False
        else:
            self.clearUnpackDir()
            message = errorMsg
            # Failed message:
            message += "\n\n" + _("Update failed.\nCheck the status by selecting interesting and pressing OK.")
            self.session.open(MessageBox, message, type=MessageBox.TYPE_ERROR, timeout=-1)
            return False

    def terminate(self):
        self.terminating = True
        if self.downloader:
            self.downloader.terminate()
            self.downloader = None
        if self.cmd:
            self.cmd.kill()
        self.clearTmpData()

    def __getStepDesc(self, title, execFunction, breakable=True, ignoreError=False, repeatCount=0):
        return {'title': title, 'execFunction': execFunction, 'breakable': breakable, 'ignoreError': ignoreError, 'info': _("Pending"), 'progressFun': None, 'repeatCount': repeatCount, 'icon': IPTVUpdateWindow.ICON.WAITING}

    def getStepsList(self):
        self.list = []
        # GitHub only: the version.py of the repository, then its archive (the old server lists on the
        # vline / GitLab servers are gone)
        self.list.append(self.__getStepDesc(title=_("Add repository last version."), execFunction=self.stepGetGitlab))
        self.list.append(self.__getStepDesc(title=_("Obtaining server list."), execFunction=self.stepUseGitHubVersion))
        self.list.append(self.__getStepDesc(title=_("Downloading an update packet."), execFunction=self.stepGetArchive))
        self.list.append(self.__getStepDesc(title=_("Extracting an update packet."), execFunction=self.stepUnpackArchive))
        self.list.append(self.__getStepDesc(title=_("Copy post installed binaries."), execFunction=self.stepCopyPostInatalledBinaries, breakable=True, ignoreError=True))
        self.list.append(self.__getStepDesc(title=_("Executing user scripts."), execFunction=self.stepExecuteUserScripts))
        self.list.append(self.__getStepDesc(title=_("Checking version."), execFunction=self.stepCheckFiles))
        self.list.append(self.__getStepDesc(title=_("Removing unnecessary files."), execFunction=self.stepRemoveUnnecessaryFiles, breakable=True, ignoreError=True))
        self.list.append(self.__getStepDesc(title=_("Confirmation of installation."), execFunction=self.stepConfirmInstalation))
        self.list.append(self.__getStepDesc(title=_("Removing the old version."), execFunction=self.stepRemoveOldVersion, breakable=False, ignoreError=True, repeatCount=2))
        self.list.append(self.__getStepDesc(title=_("Installing new version."), execFunction=self.stepInstallNewVersion, breakable=False, ignoreError=False, repeatCount=3))
        return self.list

    def isReadyToExecuteStep(self, currStepIdx):
        if not self.downloader and not self.cmd:
            return True
        else:
            return False

    #########################################################
    # STEPS IMPLEMENTATION METHODS
    #########################################################
    def stepUseGitHubVersion(self):
        printDBG('UpdateMainAppImpl.stepUseGitHubVersion')
        self.__selectServer([self.gitlabList])

    def stepGetGitlab(self):
        printDBG('UpdateMainAppImpl.stepGetGitlab')
        self.clearTmpData()
        sts, msg = self.createPath(self.tmpDir)
        if not sts:
            self.stepFinished(-1, msg)
            return
        serverUrl = "https://raw.githubusercontent.com/{0}/master/IPTVPlayer/version.py".format(GITHUB_UPDATE_REPO)
        self.startDownload(serverUrl, os_path.join(self.tmpDir, 'lastversion.py'), self.__serversListGitlabFinished)

    def stepGetArchive(self):
        self.sourceArchive = os_path.join(self.tmpDir, 'iptvplayer_archive.tar.gz')
        self.startDownload(self.serversList[self.currServIdx]['url'], self.sourceArchive, self.__archiveDownloadFinished)

    def startDownload(self, url, filePath, callBackFun):
        # the box's downloader first (wget for https), then pycurl and pwget when it fails
        first = UpdateDownloaderCreator(url)
        self.downloadChain = [first] + [cls for cls in (PyCurlUpdateDownloader, PwgetDownloader) if not isinstance(first, cls)]
        self.nextDownload(url, filePath, callBackFun)

    def nextDownload(self, url, filePath, callBackFun):
        self.downloader = self.downloadChain.pop(0)
        if not isinstance(self.downloader, BaseDownloader):
            self.downloader = self.downloader()
        printDBG('UpdateMainAppImpl.nextDownload [%s] url[%s]' % (self.downloader.getName(), url))
        self.downloader.subscribersFor_Finish.append(boundFunction(self.downloadFinished, callBackFun, None))
        self.downloader.start(url, filePath)

    def stepUnpackArchive(self):
        # the unpacked archive needs about twice its size (19 MB -> 39 MB, 11/2026); /tmp is a tmpfs in RAM on most
        # images and too small for that on boxes with little RAM ("No space left on device" from tar, "Return code 2")
        try:
            requiredSpace = int(os_path.getsize(self.sourceArchive) * 2.5)
        except Exception:
            printExc()
            requiredSpace = 0
        self.unpackDir = self.__getUnpackDir(requiredSpace)
        if not self.unpackDir:
            sts, msg = self.checkForFreeSpace(self.tmpDir, requiredSpace)
            self.stepFinished(-1, msg + '\n' + self.__tmpFolderHint())
            return
        self.destinationArchive = os_path.join(self.unpackDir, 'iptv_archive')
        self.ExtensionTmpPath = os_path.join(self.destinationArchive, self.serversList[self.currServIdx]['subdir'])
        printDBG('UpdateMainAppImpl.stepUnpackArchive: sourceArchive[%s] -> destinationArchive[%s] -> ExtensionTmpPath[%s]' % (self.sourceArchive, self.destinationArchive, self.ExtensionTmpPath))
        sts, msg = self.createPath(self.destinationArchive)
        if not sts:
            self.stepFinished(-1, msg)
            return

        # (the glob outside the quotes: "dir/*" in quotes removed nothing)
        cmd = 'rm -rf "%s"/* > /dev/null 2>&1; tar -xzf "%s" -C "%s" 2>&1; PREV_RET=$?; rm -f "%s" > /dev/null 2>&1; (exit $PREV_RET)' % (self.destinationArchive, self.sourceArchive, self.destinationArchive, self.sourceArchive)
        self.cmd = iptv_system(cmd, self.__unpackCmdFinished)

    def __getUnpackDir(self, requiredSpace):
        # the folder for temporary data when it has room, else a writable mounted disk (HDD, USB stick) with room;
        # None when there is none
        if not requiredSpace or FreeSpace(self.tmpDir, requiredSpace, 1):
            return self.tmpDir
        mountPoints = ['/media/hdd', '/hdd', '/media/usb']
        try:
            with open('/proc/mounts') as f:
                for line in f.read().splitlines():
                    parts = line.split()
                    if len(parts) > 1 and parts[1].startswith('/media/'):
                        mountPoints.append(parts[1].replace('\\040', ' '))
        except Exception:
            printExc()
        for mountPoint in mountPoints:
            try:
                if os_path.isdir(mountPoint) and os_access(mountPoint, W_OK) and IsRealStoragePresent(mountPoint) and FreeSpace(mountPoint, requiredSpace, 1):
                    printDBG('UpdateMainAppImpl: [%s] too small, unpacking on [%s]' % (self.tmpDir, mountPoint))
                    return os_path.join(mountPoint, '.iptv_update')
            except Exception:
                printExc()
        return None

    def __tmpFolderHint(self):
        return _('Set "Folder for temporary data" in the E2iPlayer settings to a USB stick or a hard disk.')

    def clearUnpackDir(self):
        # the unpacked archive on a disk (the folder for temporary data goes with clearTmpData)
        if self.unpackDir and self.unpackDir != self.tmpDir:
            try:
                rmtree(self.unpackDir)
            except Exception:
                printExc('WARNING')

    def stepCheckFiles(self):
        code, msg = self.checkVersionFile(os_path.join(self.ExtensionTmpPath, 'IPTVPlayer'))
        self.stepFinished(code, msg)

    def stepRemoveUnnecessaryFiles(self):
        printDBG("stepRemoveUnnecessaryFiles")
        hostsPath = os_path.join(self.ExtensionTmpPath, 'IPTVPlayer/hosts/')
        webPath = os_path.join(self.ExtensionTmpPath, 'IPTVPlayer/Web/')
        # all icons and logos are kept: the host selector picks its size by
        # screen width (135px on FHD), not by the icon size setting, and a
        # "host*.png" wildcard also hit other hosts (hdfilme -> hdfilmetv)
        cmds = []

        # remove Web iterface module if not needed
        if not config.plugins.iptvplayer.IPTVWebIterface.value:
            cmds.append('rm -rf %s' % (webPath))

        # removing not needed hosts
        if config.plugins.iptvplayer.remove_diabled_hosts.value:
            enabledHostsList = GetEnabledHostsList()
            hostsFromList = GetHostsList(fromList=True, fromHostFolder=False)
            hostsFromFolder = GetHostsList(fromList=False, fromHostFolder=True)
            for hostItem in hostsFromList:
                if hostItem not in enabledHostsList and hostItem in hostsFromFolder:
                    cmds.append('rm -f %s' % (hostsPath + 'host{0}.py*'.format(hostItem)))

            # we need to prepare temporary file with removing cmds because cmd can be to long
            cmdFilePath = GetTmpDir('.iptv_remove_cmds.sh')
            cmds.insert(0, '#!/bin/sh')
            cmds.append('exit 0\n')
            text = '\n'.join(cmds)
            WriteTextFile(cmdFilePath, text, 'ascii')
            cmd = '/bin/sh "{0}" '.format(cmdFilePath)
            #cmd = '/bin/sh "{0}" && rm -rf "{1}" '.format(cmdFilePath, cmdFilePath)
        else:
            cmd = ' && '.join(cmds) or 'true'
        printDBG("stepRemoveUnnecessaryFiles cmdp[%s]" % cmd)
        self.cmd = iptv_system(cmd, self.__removeUnnecessaryFilesCmdFinished)

    def stepCopyPostInatalledBinaries(self, init=True, code=0, msg=''):
        # get users scripts
        if init:
            self.copyBinariesCmdList = []
            if fileExists("%s/libs/iptvsubparser/_subparser.so" % os_path.join(self.ExtensionPath, 'IPTVPlayer')):
                self.copyBinariesCmdList.append('cp -f "%s/libs/iptvsubparser/_subparser.so" "%s/libs/iptvsubparser/_subparser.so"  2>&1 ' % (os_path.join(self.ExtensionPath, 'IPTVPlayer'), os_path.join(self.ExtensionTmpPath, 'IPTVPlayer')))

            if fileExists("%s/libs/e2ipycurl/pycurl.so" % os_path.join(self.ExtensionPath, 'IPTVPlayer')):
                self.copyBinariesCmdList.append('cp -f "%s/libs/e2ipycurl/pycurl.so" "%s/libs/e2ipycurl/pycurl.so"  2>&1 ' % (os_path.join(self.ExtensionPath, 'IPTVPlayer'), os_path.join(self.ExtensionTmpPath, 'IPTVPlayer')))

            if fileExists("%s/libs/e2icjson/e2icjson.so" % os_path.join(self.ExtensionPath, 'IPTVPlayer')):
                self.copyBinariesCmdList.append('cp -f "%s/libs/e2icjson/e2icjson.so" "%s/libs/e2icjson/e2icjson.so"  2>&1 ' % (os_path.join(self.ExtensionPath, 'IPTVPlayer'), os_path.join(self.ExtensionTmpPath, 'IPTVPlayer')))

            binPath = "%s/bin/" % (os_path.join(self.ExtensionPath, 'IPTVPlayer'))
            binariesTab = [('exteplayer3', config.plugins.iptvplayer.exteplayer3path.value),
                           ('gstplayer', config.plugins.iptvplayer.gstplayerpath.value),
                           ('wget', config.plugins.iptvplayer.wgetpath.value),
                           ('hlsdl', config.plugins.iptvplayer.hlsdlpath.value),
                           ('cmdwrap', config.plugins.iptvplayer.cmdwrappath.value),
                           ('duk', config.plugins.iptvplayer.dukpath.value),
                           ('f4mdump', config.plugins.iptvplayer.f4mdumppath.value),
                           ('uchardet', config.plugins.iptvplayer.uchardetpath.value)]
            for binItem in binariesTab:
                if binPath in binItem[1]:
                    self.copyBinariesCmdList.append('cp -f "%s/%s" "%s/bin/"  2>&1 ' % (binPath, binItem[0], os_path.join(self.ExtensionTmpPath, 'IPTVPlayer')))

            if 0 < len(self.copyBinariesCmdList):
                self.copyBinariesMsg = ''
            else:
                self.copyBinariesMsg = _("Nothing to do here.")

        self.copyBinariesMsg += msg
        if 0 != code:
            self.stepFinished(-1, _("Problem with copy binary.\n") + self.copyBinariesMsg)
        elif 0 < len(self.copyBinariesCmdList):
            cmd = self.copyBinariesCmdList.pop()
            self.cmd = iptv_system(cmd, self.__copyBinariesCmdFinished)
        else:
            self.stepFinished(0, _("Completed.\n") + self.copyBinariesMsg)

    def stepExecuteUserScripts(self, init=True, code=0, msg=''):
        # get users scripts
        if init:
            self.customUserCmdList = self.__getUserCmdsList()
            if 0 < len(self.customUserCmdList):
                self.customUserMsg = ''
            else:
                self.customUserMsg = _("No user scripts.")

        self.customUserMsg += msg
        if 0 != code:
            self.stepFinished(-1, _("Problem with user script execution.\n") + self.customUserMsg)
        elif 0 < len(self.customUserCmdList):
            cmd = self.customUserCmdList.pop()
            self.cmd = iptv_system(cmd, self.__userCmdFinished)
        else:
            self.stepFinished(0, _("Completed.\n") + self.customUserMsg)

    def stepConfirmInstalation(self, confirmed=None):
        if None == confirmed:
            self.session.openWithCallback(self.stepConfirmInstalation, MessageBox, _("Version [%s] is ready for installation. After installation, restart of the system will be done.\nDo you want to continue?") % self.serversList[self.currServIdx]['version'], type=MessageBox.TYPE_YESNO, timeout=-1)
        else:
            if confirmed:
                self.stepFinished(0, _("Installation has been confirmed."))
            else:
                self.stepFinished(-1, _("Installation has been aborted."))

    def stepRemoveOldVersion(self):
        cmd = 'rm -rf "%s"/*' % (os_path.join(self.ExtensionPath, 'IPTVPlayer'))
        printDBG('UpdateMainAppImpl.stepRemoveOldVersion cmd[%s]' % cmd)
        self.cmd = iptv_system(cmd, self.__removeOldVersionCmdFinished)

    def stepInstallNewVersion(self):
        cmd = 'cp -rf "%s"/* "%s"/ 2>&1' % (os_path.join(self.ExtensionTmpPath, 'IPTVPlayer'), os_path.join(self.ExtensionPath, 'IPTVPlayer'))
        printDBG('UpdateMainAppImpl.stepInstallNewVersion cmd[%s]' % cmd)
        self.cmd = iptv_system(cmd, self.__installNewVersionCmdFinished)

    def downloadFinished(self, callBackFun, arg, status):
        printDBG('UpdateMainAppImpl.downloadFinished, status[%s]' % (status))
        self.downloader.subscribersFor_Finish = []
        if self.terminating:
            printDBG('UpdateMainAppImpl.downloadFinished closing')
            return
        if DMHelper.STS.DOWNLOADED != status and getattr(self, 'downloadChain', None):
            # also with a file on disk: GitHub sends no size for the archive, a cut one would only fail at tar
            printDBG('UpdateMainAppImpl.downloadFinished [%s] failed (localFileSize[%d]), next downloader' % (self.downloader.getName(), self.downloader.getLocalFileSize(True)))
            self.nextDownload(self.downloader.getUrl(), self.downloader.getFullFileName(), callBackFun)
            return
        callBackFun(arg, status)

    def clearTmpData(self):
        try:
            rmtree(self.tmpDir)
        except Exception:
            printExc('WARNING')
        self.clearUnpackDir()

    ##############################################################################
    # SERWERS LISTS STEP'S PRIVATES METHODS
    ##############################################################################
    def __serversListGitlabFinished(self, arg, status):
        url = self.downloader.getUrl()
        filePath = self.downloader.getFullFileName()
        self.downloader = None
        printDBG('UpdateMainAppImpl.__serversListGitlabFinished url[%s], filePath[%s] ' % (url, filePath))
        if DMHelper.STS.DOWNLOADED != status:
            msg = _("Problem with downloading the packet:\n[%s].") % url
            self.stepFinished(-1, msg)
        else:
            newVerNum = ''
            newVerFile = os_path.join(self.tmpDir, 'lastversion.py')
            verPattern = self.VERSION_PATTERN
            if os_path.isfile(newVerFile):
                try:
                    with open(newVerFile, "r") as verFile:
                        data = verFile.read()
                    newVerNum = CParsingHelper.getSearchGroups(data, verPattern)[0]
                except Exception:
                    printExc()
                if 13 == len(newVerNum):
                    repoFullName = GITHUB_UPDATE_REPO
                    # GitHub's tarball extracts into "<repo>-<branch>/", not
                    # "<owner>-<repo>-<branch>/" - only the repo name (after
                    # the last "/") belongs here, same as the old code only
                    # ever used the GitLab nick (owner), never the repo name,
                    # because GitLab's old URL scheme hardcoded "e2iplayer"
                    repoName = repoFullName.rsplit('/', 1)[-1]
                    sourceUrl = "https://github.com/{0}/archive/refs/heads/master.tar.gz".format(repoFullName)
                    self.gitlabList = {'name': 'github.com', 'version': newVerNum, 'url': sourceUrl, 'subdir': '%s-master/' % repoName, 'pyver': 'X.X', 'packagetype': 'sourcecode'}
                    printDBG("__serversListGitlabFinished: [%s]" % str(self.gitlabList))
                    self.stepFinished(0, _("GitHub version from {0} was downloaded successfully.").format(repoFullName))
                else:
                    msg = _("Wrong version: [%s].") % str(self.gitlabList)
                    self.stepFinished(-1, msg)
            else:
                msg = _("File not found:\n[%s].") % filePath
                self.stepFinished(-1, msg)
        return

    def __selectServer(self, serversList):
        # the versions to offer (filtered by version, python, packet type), one is taken right away
        def versionKey(server):
            try:
                return int(server['version'].replace('.', ''))
            except Exception:
                return 0
        try:
            currVerNum = int(GetIPTVPlayerVerstion().replace('.', ''))
        except Exception:
            printDBG('Version of the current instalation [%s]' % GetIPTVPlayerVerstion())
            currVerNum = 0
        pythonVer = GetShortPythonVersion()

        self.serversList = serversList
        if 0 < len(serversList):
            options = []
            self.serversList.sort(key=versionKey, reverse=True)
            for idx in range(len(serversList)):
                server = serversList[idx]
                if not config.plugins.iptvplayer.hiddenAllVersionInUpdate.value:
                    try:
                        newVerNum = int(server['version'].replace('.', ''))
                    except Exception:
                        continue
                    #printDBG("newVerNum[%s], currVerNum[%s]" % (newVerNum, currVerNum))
                    if newVerNum < currVerNum and not config.plugins.iptvplayer.downgradePossible.value:
                        continue
                    if newVerNum == currVerNum and not self.allowTheSameVersion:
                        continue
                    if 'X.X' != server['pyver'] and pythonVer != server['pyver']:
                        continue

                name = "| %s | python %s | %s | %s |" % (server['version'], server['pyver'], server['packagetype'], server['name'])
                #printDBG("server list: " + name)
                options.append((name, idx))
            if 1 == len(options):
                # GitHub offers one version: no list to choose from (the installation is confirmed later)
                self.__selServerCallBack(options[0])
            elif 0 < len(options):
                self.session.openWithCallback(self.__selServerCallBack, ChoiceBox, title=_("Select update server"), list=options)
            else:
                self.stepFinished(-1, _("There is no update for the current configuration."))
        else:
            self.stepFinished(-1, _("Update not available."))

    def __selServerCallBack(self, retArg):
        if retArg and len(retArg) == 2:
            # the GitHub archive holds the whole plugin (graphics and icons included): no extra
            # graphics / icons packages or encrypted archives like on the old servers
            self.currServIdx = retArg[1]
            self.stepFinished(0, _("Selected version [%s].") % retArg[0])
        else:
            self.stepFinished(-1, _("Update server not selected."))

    ##############################################################################
    # GET ARCHIVE STEP'S PRIVATES METHODS
    ##############################################################################
    def __archiveDownloadFinished(self, arg, status):
        url = self.downloader.getUrl()
        filePath = self.downloader.getFullFileName()
        remoteFileSize = self.downloader.getRemoteFileSize()
        localFileSize = self.downloader.getLocalFileSize(True)
        self.downloader = None
        printDBG('UpdateMainAppImpl.__archiveDownloadFinished url[%s], filePath[%s], remoteFileSize[%d], localFileSize[%d] ' % (url, filePath, remoteFileSize, localFileSize))
        if DMHelper.STS.DOWNLOADED != status and remoteFileSize > localFileSize:
            sts, msg = self.checkForFreeSpace(self.tmpDir, remoteFileSize - localFileSize)
            if sts:
                msg = _("Problem with downloading the packet:\n[%s].") % url
            else:
                msg += '\n' + self.__tmpFolderHint()
            self.stepFinished(-1, msg)
        else:
            self.stepFinished(0, _("Update packet was downloaded successfully."))
        return

    ##############################################################################
    # UNPACK ARCHIVE STEP'S PRIVATES METHODS
    ##############################################################################
    def __unpackCmdFinished(self, status, outData):
        self.cmd = None
        if 0 != status:
            code = -1
            msg = _("Problem with extracting the archive. Return code [%d]\n%s.") % (status, outData)
        else:
            code = 0
            msg = _("Unpacking the archive completed successfully.")
        self.stepFinished(code, msg)

    ##############################################################################
    # REMOVE UNNECESSARY FILES STEP'S PRIVATES METHODS
    ##############################################################################
    def __removeUnnecessaryFilesCmdFinished(self, status, outData):
        code = -1
        msg = ""
        self.cmd = None
        if 0 != status:
            code = -1
            msg = _("Error. Return code [%d]\n%s.") % (status, outData)
        else:
            code = 0
            msg = _("Success.")
        self.stepFinished(code, msg)

    ##############################################################################
    # ExecuteUserScripts STEP'S PRIVATES METHODS
    ##############################################################################
    def __getUserCmdsList(self):
        printDBG('UpdateMainAppImpl.__getScriptsList begin')
        cmdList = []
        try:
            pathWithUserScripts = os_path.join(self.ExtensionPath, 'IPTVPlayer/iptvupdate/custom/')
            fileList = os_listdir(pathWithUserScripts)
            filePaths = [os_path.join(pathWithUserScripts, x) for x in fileList]
            keepScript = os_path.basename(KEEP_SCRIPT)
            if keepScript not in fileList or isModKeepScript(os_path.join(pathWithUserScripts, keepScript)):
                # the script of the new version instead: hostxxx is kept, the files of the mod are replaced
                filePaths = [os_path.join(pathWithUserScripts, x) for x in fileList if x != keepScript]
                filePaths.append(os_path.join(self.ExtensionTmpPath, 'IPTVPlayer', KEEP_SCRIPT))
            for filePath in filePaths:
                # separate file name and file extension
                fileName, fileExt = os_path.splitext(filePath)
                if os_path.isfile(filePath):
                    if fileExt in ['.pyo', '.pyc', '.py']:
                        interpreterBinName = 'python'
                    elif '.sh' == fileExt:
                        interpreterBinName = 'sh'
                    else:
                        continue
                    cmdList.append('%s "%s" "%s" "%s" 2>&1 ' % (interpreterBinName, filePath, os_path.join(self.ExtensionPath, 'IPTVPlayer/'), os_path.join(self.ExtensionTmpPath, 'IPTVPlayer/')))
            cmdList.sort()
        except Exception:
            printExc()
        printDBG('UpdateMainAppImpl.__getScriptsList [%r]' % cmdList)
        return cmdList

    def __copyBinariesCmdFinished(self, status, outData):
        self.cmd = None
        if 0 != status:
            code = -1
        else:
            code = 0
        msg = '------------\nstatus[%d]\n[%s]\n------------\n' % (status, outData)
        self.stepCopyPostInatalledBinaries(init=False, code=code, msg=msg)

    def __userCmdFinished(self, status, outData):
        self.cmd = None
        if 0 != status:
            code = -1
        else:
            code = 0
        msg = '------------\nstatus[%d]\n[%s]\n------------\n' % (status, outData)
        self.stepExecuteUserScripts(init=False, code=code, msg=msg)

    ##############################################################################
    # Instalation new version STEP'S PRIVATES METHODS
    ##############################################################################
    def __removeOldVersionCmdFinished(self, status, outData):
        self.cmd = None
        if 0 != status:
            code = -1
            msg = self.messages['problem_removal'] % (status, outData)
        else:
            code = 0
            msg = self.messages['completed']
        self.stepFinished(code, msg)

    def __installNewVersionCmdFinished(self, status, outData):
        self.cmd = None
        if 0 != status:
            msg = self.messages['problem_install'] % (status, outData)
            self.stepFinished(-1, msg)
        else:
            unpackDir = self.unpackDir if self.unpackDir and self.unpackDir != self.tmpDir else ''
            self.cmd = iptv_system('rm -rf "%s" %s && sync' % (self.tmpDir, '"%s"' % unpackDir if unpackDir else ''), self.__doSyncCallBack)
        return

    def __doSyncCallBack(self, status, outData):
        self.cmd = None
        code, msg = self.checkVersionFile(os_path.join(self.ExtensionPath, 'IPTVPlayer'))
        self.stepFinished(code, msg)
