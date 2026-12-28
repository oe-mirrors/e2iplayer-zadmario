# -*- coding: utf-8 -*-
#
#  Konfigurator dla iptv 2013
#  autorzy: j00zek, samsamsam
#

###################################################
# LOCAL import
###################################################
from Plugins.Extensions.IPTVPlayer.tools.iptvtools import printDBG, printExc, GetSkinsList, GetHostsList, GetEnabledHostsList, \
                                                          IsHostEnabled, IsExecutable, CFakeMoviePlayerOption, GetAvailableIconSize, \
                                                          IsWebInterfaceModuleAvailable, SetIconsHash, SetGraphicsHash, \
                                                          defaultToolPath, GetFFmpegPath, GetFFprobePath, GetQjsPath, GetLsdirPath, Which
from Plugins.Extensions.IPTVPlayer.libs.curlimpersonate import getImpersonateBinary
from Plugins.Extensions.IPTVPlayer.iptvupdate.updatemainwindow import IPTVUpdateWindow, UpdateMainAppImpl
from Plugins.Extensions.IPTVPlayer.components.iptvplayerinit import TranslateTXT as _, IPTVPlayerNeedInit
from Plugins.Extensions.IPTVPlayer.components.configbase import ConfigBaseWidget, COLORS_DEFINITONS
from Plugins.Extensions.IPTVPlayer.components.confighost import ConfigHostsMenu
from Plugins.Extensions.IPTVPlayer.components.iptvdirbrowser import IPTVDirectorySelectorWidget, IPTVFileSelectorWidget
from Plugins.Extensions.IPTVPlayer.components.configsecret import ConfigSecret, ConfigLogin
from Plugins.Extensions.IPTVPlayer.setup.iptvsetupwidget import IPTVSetupMainWidget
###################################################

###################################################
# FOREIGN import
###################################################
from Screens.MessageBox import MessageBox
from Screens.Screen import Screen
from Screens.ChoiceBox import ChoiceBox
from os import path as os_path
import re

from Components.ActionMap import ActionMap, HelpableActionMap
from Components.Label import Label
from Components.config import config, ConfigSubsection, ConfigSelection, ConfigDirectory, ConfigYesNo, ConfigOnOff, Config, ConfigInteger, \
                              ConfigSubList, ConfigText, getConfigListEntry, configfile, ConfigNothing, NoSave
from Components.ConfigList import ConfigListScreen
from Tools.BoundFunction import boundFunction
from Tools.Directories import resolveFilename, fileExists, SCOPE_PLUGINS
###################################################


class ConfigToolPath(ConfigText):
    # path of a tool E2iPlayer finds on its own: an empty entry shows the one in use ("Auto: /usr/bin/ffmpeg").
    # Only the display, the value stays empty
    def __init__(self, finder):
        ConfigText.__init__(self, default="", fixed_size=False)
        self.finder = finder

    def getMulti(self, selected):
        multi = ConfigText.getMulti(self, selected)
        if self.value.strip():
            return multi
        path = ''
        try:
            path = Which(self.finder() or '')
        except Exception:
            printExc()
        # without the cursor marks of the empty text (some images return only two values)
        return (multi[0], '%s: %s' % (_("Auto"), path or _("not found"))) + tuple([] for x in multi[2:])


###################################################
# Config options for HOST
###################################################
config.plugins.iptvplayer = ConfigSubsection()

config.plugins.iptvplayer.FakeEntry = NoSave(ConfigNothing())
#show/hide sections
config.plugins.iptvplayer.hiddenConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.basicConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.prxyConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.buffConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.downConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.captConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.subtConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.playConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.otherConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.metaConfVisible = NoSave(ConfigNothing())
config.plugins.iptvplayer.torrConfVisible = NoSave(ConfigNothing())

from Plugins.Extensions.IPTVPlayer.components.configextmovieplayer import ConfigExtMoviePlayer

config.plugins.iptvplayer.plarform = ConfigSelection(default="auto", choices=[("auto", "auto"), ("mipsel", _("mipsel")), ("sh4", _("sh4")), ("i686", _("i686")), ("armv7", _("armv7")), ("armv5t", _("armv5t")), ("unknown", _("unknown"))])
config.plugins.iptvplayer.plarformfpuabi = ConfigSelection(default="", choices=[("", ""), ("hard_float", _("Hardware floating point")), ("soft_float", _("Software floating point"))])

config.plugins.iptvplayer.exteplayer3path = ConfigText(default=defaultToolPath("exteplayer3"), fixed_size=False)
config.plugins.iptvplayer.gstplayerpath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.wgetpath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.hlsdlpath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.cmdwrappath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.dukpath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.rtmpdumppath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.f4mdumppath = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.uchardetpath = ConfigText(default="", fixed_size=False)
# empty = found on its own (ffmpeg: /iptvplayer_rootfs, then PATH; qjs: PATH; curl-impersonate:
# /usr/bin, /usr/local/bin, then PATH); a set path that is not executable is ignored as well
config.plugins.iptvplayer.ffmpegpath = ConfigToolPath(GetFFmpegPath)
# ffprobe (chapters of a local file in the player): empty = next to the ffmpeg path, then /usr/bin, then PATH
config.plugins.iptvplayer.ffprobepath = ConfigToolPath(GetFFprobePath)
config.plugins.iptvplayer.qjspath = ConfigToolPath(GetQjsPath)
config.plugins.iptvplayer.curlimpersonatepath = ConfigToolPath(getImpersonateBinary)
config.plugins.iptvplayer.lsdirpath = ConfigToolPath(GetLsdirPath)
# binary feed of the setup (setup/iptvsetupimpl.py FEED_URL), only for tests: empty = the official one
config.plugins.iptvplayer.binaryfeedurl = ConfigText(default="", fixed_size=False)
# SETUP_VERSION of the last finished setup, a new one starts the setup once
config.plugins.iptvplayer.setupversion = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.set_curr_title = ConfigYesNo(default=False)
config.plugins.iptvplayer.curr_title_file = ConfigText(default="", fixed_size=False)

config.plugins.iptvplayer.showcover = ConfigYesNo(default=True)
config.plugins.iptvplayer.deleteIcons = ConfigSelection(default="3", choices=[("0", _("after closing")), ("1", _("after day")), ("3", _("after three days")), ("7", _("after a week"))])
config.plugins.iptvplayer.allowedcoverformats = ConfigSelection(default="jpeg,png", choices=[("jpeg,png,gif", _("jpeg,png,gif")), ("jpeg,png", _("jpeg,png")), ("jpeg", _("jpeg")), ("all", _("all"))])
config.plugins.iptvplayer.showinextensions = ConfigYesNo(default=True)
config.plugins.iptvplayer.hostsListType = ConfigSelection(default="G", choices=[("G", _("Graphic services selector")), ("S", _("Simple list")), ("T", _("Tree list"))])
config.plugins.iptvplayer.showinMainMenu = ConfigYesNo(default=False)
config.plugins.iptvplayer.ListaGraficzna = ConfigYesNo(default=True)
config.plugins.iptvplayer.group_hosts = ConfigYesNo(default=True)
config.plugins.iptvplayer.NaszaSciezka = ConfigDirectory(default="/hdd/movie/") #, fixed_size = False)
config.plugins.iptvplayer.bufferingPath = ConfigDirectory(default=config.plugins.iptvplayer.NaszaSciezka.value) #, fixed_size = False)
config.plugins.iptvplayer.buforowanie = ConfigYesNo(default=False)
config.plugins.iptvplayer.buforowanie_m3u8 = ConfigYesNo(default=True)
config.plugins.iptvplayer.buforowanie_rtmp = ConfigYesNo(default=False)
config.plugins.iptvplayer.requestedBuffSize = ConfigInteger(2, (1, 120))
config.plugins.iptvplayer.requestedAudioBuffSize = ConfigInteger(256, (1, 10240))

config.plugins.iptvplayer.IPTVDMRunAtStart = ConfigYesNo(default=False)
config.plugins.iptvplayer.IPTVDMShowAfterAdd = ConfigYesNo(default=True)
config.plugins.iptvplayer.IPTVDMShowNotification = ConfigYesNo(default=True)
config.plugins.iptvplayer.IPTVDMMaxDownloadItem = ConfigSelection(default="1", choices=[("1", "1"), ("2", "2"), ("3", "3"), ("4", "4"), ("5", "5"), ("10", "10"), ("20", "20"), ("30", "30"), ("40", "40"), ("50", "50")])
# container of HLS (M3U8) downloads, hlsdl or ffmpeg, and of single files ffmpeg downloads (iptv_use_ffmpeg);
# auto = the one the site delivers
config.plugins.iptvplayer.hls_out_container = ConfigSelection(default="auto", choices=[("auto", _("Automatic")), ("matroska", "MKV"), ("mp4", "MP4"), ("mpegts", "TS")])
config.plugins.iptvplayer.file_out_container = ConfigSelection(default="auto", choices=[("auto", _("Automatic")), ("matroska", "MKV"), ("mp4", "MP4"), ("mpegts", "TS")])
# container of DASH (MPD) downloads, which ffmpeg muxes; a host may still set its own (ff_out_container)
config.plugins.iptvplayer.dash_out_container = ConfigSelection(default="matroska", choices=[("matroska", "MKV"), ("mp4", "MP4"), ("mpegts", "TS")])
# an HLS link with "[Language]" in its name: its master's other audio renditions as further tracks of the downloaded
# file (FFMPEGDownloader, iptv_extra_audios), or only the link's own audio
config.plugins.iptvplayer.download_all_audio = ConfigYesNo(default=True)
# subtitles a link brings along (external_sub_tracks) saved with a download: next to the file (name.de.srt), or put
# into the file when it is an MKV (else next to it as well); languages: the box language and English, or all of them
config.plugins.iptvplayer.download_subtitles = ConfigSelection(default="off", choices=[("off", _("No")), ("srt", ".srt"), ("mkv", "MKV / .srt")])
config.plugins.iptvplayer.download_subtitles_lang = ConfigSelection(default="auto", choices=[("auto", _("System language") + " + " + _("English")), ("all", _("All"))])

config.plugins.iptvplayer.AktualizacjaWmenu = ConfigYesNo(default=True)
config.plugins.iptvplayer.sortuj = ConfigYesNo(default=True)
config.plugins.iptvplayer.remove_diabled_hosts = ConfigYesNo(default=False)
config.plugins.iptvplayer.IPTVWebIterface = ConfigYesNo(default=False)
config.plugins.iptvplayer.plugin_autostart = ConfigYesNo(default=False)
config.plugins.iptvplayer.plugin_autostart_method = ConfigSelection(default="wizard", choices=[("wizard", "wizard"), ("infobar", "infobar")])

config.plugins.iptvplayer.osk_type = ConfigSelection(default="", choices=[("", _("Auto")), ("system", _("System")), ("own", _("Own model"))])
config.plugins.iptvplayer.osk_layout = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.osk_allow_suggestions = ConfigYesNo(default=True)
config.plugins.iptvplayer.osk_allow_search_history = ConfigYesNo(default=True)
config.plugins.iptvplayer.osk_remember_last_search = ConfigYesNo(default=True)
config.plugins.iptvplayer.osk_default_suggestions = ConfigSelection(default="", choices=[("", _("Auto")), ("none", _("None")), ("google", "google.com"), ("bing", "bing.com"), ("duckduckgo", "duckduckgo.com"), ("filmweb", "filmweb.pl"), ("imdb", "imdb.com"), ("filmstarts", "filmstarts.de")])
config.plugins.iptvplayer.osk_allow_host_suggestions = ConfigYesNo(default=True)
config.plugins.iptvplayer.osk_background_color = ConfigSelection(default="", choices=[('', _('Default')), ('transparent', _('Transparent')), ('#000000', _('Black')), ('#80000000', _('Darkgray')), ('#cc000000', _('Lightgray'))])
# a plain selection of "-6".."6" (number keys can't type "-", and not every
# image has ConfigSelectionNumber); the HD input line is close to its limit,
# so the positive end is kept modest
config.plugins.iptvplayer.osk_font_size_offset = ConfigSelection(default="0", choices=[(str(i), "%+d" % i if i else "0") for i in range(-6, 7)])
config.plugins.iptvplayer.osk_searchfield_align = ConfigSelection(default="left", choices=[("left", _("Left")), ("right", _("Right"))])
config.plugins.iptvplayer.osk_show_flags = ConfigYesNo(default=True)
# digits-only keypad for page numbers and number settings - off = full keyboard / row input as before
config.plugins.iptvplayer.osk_numpad = ConfigYesNo(default=True)


def GetMoviePlayerName(player):
    map = {"auto": _("auto"), "mini": _("internal"), "standard": _("standard"), 'exteplayer': _("external eplayer3"), 'extgstplayer': _("external gstplayer")}
    return map.get(player, _('unknown'))


def ConfigPlayer(player):
    return (player, GetMoviePlayerName(player))


config.plugins.iptvplayer.NaszPlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer('extgstplayer'), ConfigPlayer("standard")])

# without buffering mode
#sh4
config.plugins.iptvplayer.defaultSH4MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('exteplayer'), ConfigPlayer('extgstplayer')])
config.plugins.iptvplayer.alternativeSH4MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('exteplayer'), ConfigPlayer('extgstplayer')])

#mipsel
config.plugins.iptvplayer.defaultMIPSELMoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeMIPSELMoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

#i686
config.plugins.iptvplayer.defaultI686MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer')])
config.plugins.iptvplayer.alternativeI686MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer')])
# end without buffering mode players

#armv7
config.plugins.iptvplayer.defaultARMV7MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeARMV7MoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

#armv5t
config.plugins.iptvplayer.defaultARMV5TMoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeARMV5TMoviePlayer0 = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

# with buffering mode
#sh4
config.plugins.iptvplayer.defaultSH4MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('exteplayer'), ConfigPlayer('extgstplayer')])
config.plugins.iptvplayer.alternativeSH4MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('exteplayer'), ConfigPlayer('extgstplayer')])

#mipsel
config.plugins.iptvplayer.defaultMIPSELMoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeMIPSELMoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

#i686
config.plugins.iptvplayer.defaultI686MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer')])
config.plugins.iptvplayer.alternativeI686MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer')])

#armv7
config.plugins.iptvplayer.defaultARMV7MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeARMV7MoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

#armv5t
config.plugins.iptvplayer.defaultARMV5TMoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])
config.plugins.iptvplayer.alternativeARMV5TMoviePlayer = ConfigSelection(default="auto", choices=[ConfigPlayer("auto"), ConfigPlayer("mini"), ConfigPlayer("standard"), ConfigPlayer('extgstplayer'), ConfigPlayer('exteplayer')])

# end with buffering mode players

config.plugins.iptvplayer.SciezkaCache = ConfigDirectory(default="/hdd/IPTVCache/") #, fixed_size = False)
config.plugins.iptvplayer.NaszaTMP = ConfigDirectory(default="/tmp/") #, fixed_size = False)
config.plugins.iptvplayer.ZablokujWMV = ConfigYesNo(default=True)

config.plugins.iptvplayer.vkcom_login = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.vkcom_password = ConfigText(default="", fixed_size=False)

config.plugins.iptvplayer.fichiercom_login = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.fichiercom_password = ConfigText(default="", fixed_size=False)


config.plugins.iptvplayer.useSubtitlesParserExtension = ConfigYesNo(default=True)
config.plugins.iptvplayer.opensuborg_login = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.opensuborg_password = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.napisy24pl_login = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.napisy24pl_password = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.opensubcom_apikey = ConfigSecret(default="", fixed_size=False)
config.plugins.iptvplayer.opensubcom_login = ConfigLogin(default="", fixed_size=False)
config.plugins.iptvplayer.opensubcom_password = ConfigSecret(default="", fixed_size=False)

config.plugins.iptvplayer.debugprint = ConfigSelection(default="", choices=[("", _("no")), ("console", _("yes, to console")),
                                                                            ("debugfile", _("yes, to file /hdd/iptv.dbg")),
                                                                            ("/tmp/iptv.dbg", _("yes, to file /tmp/iptv.dbg")),
                                                                            ("/home/root/logs/iptv.dbg", _("yes, to file /home/root/logs/iptv.dbg")),
                                                                            ])

#icons
config.plugins.iptvplayer.IconsSize = ConfigSelection(default="100", choices=[("135", "135x135"), ("120", "120x120"), ("100", "100x100")])
config.plugins.iptvplayer.numOfRow = ConfigSelection(default="0", choices=[("1", "1"), ("2", "2"), ("3", "3"), ("4", "4"), ("0", "auto")])
config.plugins.iptvplayer.numOfCol = ConfigSelection(default="0", choices=[("1", "1"), ("2", "2"), ("3", "3"), ("4", "4"), ("5", "5"), ("6", "6"), ("7", "7"), ("8", "8"), ("0", "auto")])

config.plugins.iptvplayer.skin = ConfigSelection(default="auto", choices=GetSkinsList())
config.plugins.iptvplayer.use_colors = ConfigYesNo(default=True)
# MiniTV: settings, host selection, INFO, favourites, download manager, search history and E2iPlayer
# info fill the screen and show the running TV picture in a TV frame (components/minitv.py)
config.plugins.iptvplayer.minitv_menus = ConfigYesNo(default=False)

#Pin code
from Plugins.Extensions.IPTVPlayer.components.iptvpin import IPTVPinWidget
config.plugins.iptvplayer.fakePin = ConfigSelection(default="fake", choices=[("fake", "****")])
config.plugins.iptvplayer.pin = ConfigText(default="0000", fixed_size=False)
config.plugins.iptvplayer.disable_live = ConfigYesNo(default=False)
config.plugins.iptvplayer.configProtectedByPin = ConfigYesNo(default=False)
config.plugins.iptvplayer.pluginProtectedByPin = ConfigYesNo(default=False)
# a PIN protected host (iptvhostpin.py): its right PIN counts until E2iPlayer is closed, or it is asked every time
config.plugins.iptvplayer.host_pin_remember = ConfigYesNo(default=True)

config.plugins.iptvplayer.httpssslcertvalidation = ConfigYesNo(default=False)

#PROXY
config.plugins.iptvplayer.proxyurl = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.german_proxyurl = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.russian_proxyurl = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.ukrainian_proxyurl = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.alternative_proxy1 = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.alternative_proxy2 = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.alternative_proxy3 = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.alternative_proxy4 = ConfigText(default="http://user:pass@ip:port", fixed_size=False)
config.plugins.iptvplayer.alternative_proxy5 = ConfigText(default="http://user:pass@ip:port", fixed_size=False)


def GetAlternativeProxyList():
    # (slot id, label, config) of every alternative proxy - the slot id is what a host's
    # "Use proxy server:" option stores; kept as literals so the labels stay translatable
    cp = config.plugins.iptvplayer
    return [("proxy_1", _("Alternative proxy server (1)"), cp.alternative_proxy1),
            ("proxy_2", _("Alternative proxy server (2)"), cp.alternative_proxy2),
            ("proxy_3", _("Alternative proxy server (3)"), cp.alternative_proxy3),
            ("proxy_4", _("Alternative proxy server (4)"), cp.alternative_proxy4),
            ("proxy_5", _("Alternative proxy server (5)"), cp.alternative_proxy5)]


def GetAlternativeProxyChoices():
    # choices for a host's "Use proxy server:" ConfigSelection
    return [("None", _("None"))] + [(slot, label) for slot, label, cfg in GetAlternativeProxyList()]


def GetAlternativeProxyUrl(slot):
    # the address of the chosen slot, '' for "None" or an unknown slot
    for currSlot, label, cfg in GetAlternativeProxyList():
        if currSlot == slot:
            return cfg.value
    return ''


config.plugins.iptvplayer.captcha_bypass = ConfigSelection(default="", choices=[("", _("Auto")), ("mye2i", "MyE2i"), ("2captcha.com", "2captcha.com"), ("9kw.eu", "9kw.eu")])

# MyE2i: on = the address typed by hand needs a six-digit code (shown in the window title)
# and the QR code carries a one-time key, so nobody else in the network can hand results
# to the receiver; off = the plain address opens the page directly (the original behaviour)
config.plugins.iptvplayer.mye2i_security = ConfigYesNo(default=False)

config.plugins.iptvplayer.api_key_9kweu = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.api_key_2captcha = ConfigText(default="", fixed_size=False)

config.plugins.iptvplayer.myjd_login = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.myjd_password = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.myjd_jdname = ConfigText(default="", fixed_size=False)

# YouTube Data API key: the YouTube settings (original titles) and MusicBox share it
config.plugins.iptvplayer.api_key_youtube = ConfigSecret(default="", fixed_size=False)

# Update
config.plugins.iptvplayer.autoCheckForUpdate = ConfigYesNo(default=True)
config.plugins.iptvplayer.updateLastCheckedVersion = ConfigText(default="00.00.00.00", fixed_size=False)
config.plugins.iptvplayer.fakeUpdate = ConfigSelection(default="fake", choices=[("fake", "  ")])
config.plugins.iptvplayer.downgradePossible = ConfigYesNo(default=False)

# Hosts lists
config.plugins.iptvplayer.fakeHostsList = ConfigSelection(default="fake", choices=[("fake", "  ")])


# External movie player settings
config.plugins.iptvplayer.fakExtMoviePlayerList = ConfigSelection(default="fake", choices=[("fake", "  ")])

# hidden options
config.plugins.iptvplayer.hiddenAllVersionInUpdate = ConfigYesNo(default=False)
config.plugins.iptvplayer.hidden_ext_player_def_aspect_ratio = ConfigSelection(default="-1", choices=[("-1", _("default")), ("0", _("4:3 Letterbox")), ("1", _("4:3 PanScan")), ("2", _("16:9")), ("3", _("16:9 always")), ("4", _("16:10 Letterbox")), ("5", _("16:10 PanScan")), ("6", _("16:9 Letterbox"))])

config.plugins.iptvplayer.search_history_size = ConfigInteger(50, (0, 1000000))
config.plugins.iptvplayer.enableT9MainList = ConfigYesNo(default=True)
config.plugins.iptvplayer.rememberHistorySelection = ConfigYesNo(default=True)
config.plugins.iptvplayer.autoplay_start_delay = ConfigInteger(3, (0, 9))

config.plugins.iptvplayer.favourites_use_watched_flag = ConfigYesNo(default=True)
config.plugins.iptvplayer.watched_item_color = ConfigSelection(default="#808080", choices=COLORS_DEFINITONS)
config.plugins.iptvplayer.started_item_color = ConfigSelection(default="#FFFF00", choices=COLORS_DEFINITONS)
config.plugins.iptvplayer.sidecar_enabled = ConfigYesNo(default=True)
config.plugins.iptvplayer.normalize_media_names = ConfigYesNo(default=True)
# rows per page of the lists a host pages itself (a long season or list the site sends in one piece):
# "" = the host's own size, "0" = no paging (the whole list on one page)
config.plugins.iptvplayer.local_page_size = ConfigSelection(default="", choices=[("", _("Default")), ("0", _("Off")), ("50", "50"), ("100", "100"), ("200", "200"), ("500", "500")])
# OFF by default. Some link resolvers (parserVIDEASY / VIDCORE / VIDLINK /
# PEACHIFY) cannot decrypt their tokens on the box - they POST the site's
# encrypted stream token (which carries the TMDb id being played) to the
# third-party web service enc-dec.app. The settings screen makes the user
# confirm twice before this can be turned on (see ConfigMenu._confirmExternalResolve).
config.plugins.iptvplayer.allow_external_resolve = ConfigYesNo(default=False)
# the python3 branch's hosts (localmedia) ask for the download folder by this name; here it is the same option
config.plugins.iptvplayer.DownloadsDir = config.plugins.iptvplayer.NaszaSciezka
# movie/series details on the info screen of hosts which support it (libs/moviemeta.py), asked in
# the order TMDb, IMDb, TVmaze (series), Cinemeta, OMDb; TMDb and OMDb need the user's own free API
# key, the others none; TMDb and IMDb texts come in meta_language where they have them
config.plugins.iptvplayer.meta_tmdb = ConfigYesNo(default=True)
config.plugins.iptvplayer.meta_imdb = ConfigYesNo(default=True)
config.plugins.iptvplayer.meta_tvmaze = ConfigYesNo(default=True)
config.plugins.iptvplayer.meta_cinemeta = ConfigYesNo(default=True)
config.plugins.iptvplayer.meta_omdb = ConfigYesNo(default=False)
config.plugins.iptvplayer.meta_language = ConfigSelection(default="auto", choices=[("auto", _("Auto")), ("ar", _("Arabic")), ("cs", _("Czech")), ("de", _("German")), ("el", _("Greek")), ("en", _("English")), ("es", _("Spanish")), ("fr", _("French")), ("hu", _("Hungarian")), ("it", _("Italian")), ("nl", _("Dutch")), ("pl", _("Polish")), ("pt", _("Portuguese")), ("ru", _("Russian")), ("tr", _("Turkish")), ("uk", _("Ukrainian"))])
config.plugins.iptvplayer.meta_tmdb_apikey = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.meta_omdb_apikey = ConfigText(default="", fixed_size=False)
# 16:9 pictures (an episode's still, a title's backdrop) from the same services instead of the portrait poster: list icons of
# the hosts which set them, the info picture and the download sidecar .jpg
config.plugins.iptvplayer.meta_images_169 = ConfigYesNo(default=False)
# MENU -> "Trailer" of a list row / blue key of the INFO page (components/iptvtrailer.py): the trailer in the language
# of the details (auto = E2iPlayer's), a fixed language or the original one; the words added to the YouTube search
# (empty = the usual ones of the language, e.g. "Trailer Deutsch"); play the first hit at once instead of the list
config.plugins.iptvplayer.trailer_language = ConfigSelection(default="auto", choices=[("auto", _("Language of the details")), ("original", _("Original")), ("ar", _("Arabic")), ("cs", _("Czech")), ("de", _("German")), ("el", _("Greek")), ("en", _("English")), ("es", _("Spanish")), ("fr", _("French")), ("hu", _("Hungarian")), ("it", _("Italian")), ("nl", _("Dutch")), ("pl", _("Polish")), ("pt", _("Portuguese")), ("ru", _("Russian")), ("tr", _("Turkish")), ("uk", _("Ukrainian"))])
config.plugins.iptvplayer.trailer_search_suffix = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.trailer_autoplay = ConfigYesNo(default=False)

# folder of the account files of hosts like hostxtream / hoststalker (<ConfigDir>/IPTVAccounts/), same place as in
# the python3 branch; no settings row - zadmario keeps its own settings files in GetConfigDir()
config.plugins.iptvplayer.ConfigDir = ConfigDirectory(default="/etc/enigma2/IPTVPlayer/")
# live HLS through curl-impersonate (iptvdm/impersonatehlsdownloader.py): buffered playback starts this many seconds
# behind the live edge; no settings row - zadmario's hlsdl has its own live start
config.plugins.iptvplayer.hlsdlLiveStartOffset = ConfigSelection(default="default", choices=[("default", _("Default (2 minutes)")), ("60", _("1 minute")), ("30", _("30 seconds")), ("15", _("15 seconds")), ("5", _("5 seconds")), ("0", _("At the live edge"))])

# torrent playback through a local TorrServer (libs/torrserver.py) - the user installs the binary;
# off by default because a torrent client also sends data to other peers unless upload is disabled
config.plugins.iptvplayer.torrserver_enabled = ConfigYesNo(default=False)
# empty = search $PATH and the usual folders; a folder or the full path of the binary (OK in the
# configuration opens a file browser)
config.plugins.iptvplayer.torrserver_path = ConfigText(default="", fixed_size=False)
config.plugins.iptvplayer.torrserver_port = ConfigInteger(8090, (1024, 65535))
config.plugins.iptvplayer.torrserver_cache = ConfigSelection(default="64", choices=[("32", "32 MB"), ("64", "64 MB"), ("128", "128 MB"), ("256", "256 MB"), ("512", "512 MB")])
config.plugins.iptvplayer.torrserver_preload = ConfigSelection(default="50", choices=[("0", _("Off")), ("25", "25%"), ("50", "50%"), ("75", "75%"), ("100", "100%")])
config.plugins.iptvplayer.torrserver_upload = ConfigYesNo(default=False)
config.plugins.iptvplayer.torrserver_stop_on_exit = ConfigYesNo(default=True)
# TorrServer's own web interface (http://<receiver>:<port>) from other devices of the home network; off =
# bound to 127.0.0.1, only E2iPlayer reaches it (TorrServer's web interface has no password by default)
config.plugins.iptvplayer.torrserver_lan = ConfigYesNo(default=False)
# cache in RAM (default) or in a folder on HDD/USB - TorrServer then keeps the pieces in <folder>/TorrServer
config.plugins.iptvplayer.torrserver_cache_location = ConfigSelection(default="ram", choices=[("ram", _("RAM")), ("disk", _("Folder on HDD / USB"))])
config.plugins.iptvplayer.torrserver_cache_dir = ConfigDirectory(default="/media/hdd/")
config.plugins.iptvplayer.torrserver_disk_cache = ConfigSelection(default="2048", choices=[("1024", "1 GB"), ("2048", "2 GB"), ("4096", "4 GB"), ("8192", "8 GB"), ("16384", "16 GB"), ("32768", "32 GB")])
config.plugins.iptvplayer.torrserver_remove_cache = ConfigYesNo(default=True)
# TorrServer's own settings (BTSets) - values as TorrServer takes them: rates in KB/s, timeout in seconds
config.plugins.iptvplayer.torrserver_connections = ConfigSelection(default="25", choices=[("10", "10"), ("25", "25"), ("50", "50"), ("100", "100"), ("200", "200")])
config.plugins.iptvplayer.torrserver_dl_limit = ConfigSelection(default="0", choices=[("0", _("unlimited")), ("512", "512 KB/s"), ("1024", "1 MB/s"), ("2048", "2 MB/s"), ("5120", "5 MB/s"), ("10240", "10 MB/s")])
config.plugins.iptvplayer.torrserver_ul_limit = ConfigSelection(default="512", choices=[("0", _("unlimited")), ("128", "128 KB/s"), ("256", "256 KB/s"), ("512", "512 KB/s"), ("1024", "1 MB/s"), ("2048", "2 MB/s")])
config.plugins.iptvplayer.torrserver_readahead = ConfigSelection(default="95", choices=[("50", "50%"), ("75", "75%"), ("95", "95%"), ("100", "100%")])
config.plugins.iptvplayer.torrserver_timeout = ConfigSelection(default="30", choices=[("30", "30 s"), ("60", "60 s"), ("120", "2 min"), ("300", "5 min")])
config.plugins.iptvplayer.torrserver_encrypt = ConfigYesNo(default=False)
config.plugins.iptvplayer.torrserver_dlna = ConfigYesNo(default=False)


def GetTorrentWarning():
    # shown when torrent playback is switched on, as a yes/no question
    return _("Torrents are peer-to-peer: while a torrent plays, the receiver connects to other users and your IP address is visible to them. "
             "Depending on your country, downloading or sharing copyrighted content through torrents may be illegal - you alone are "
             "responsible for what you play. Upload to other peers stays off unless you switch it on.\n\n"
             "TorrServer itself is not part of E2iPlayer, it has to be installed separately.")


def IsExternalResolveAllowed():
    # asked by parserVIDEASY / parserVIDCORE / parserVIDLINK / parserPEACHIFY
    # before they contact enc-dec.app
    return config.plugins.iptvplayer.allow_external_resolve.value


def IsVidcoreResolvable():
    # asked by the hosts that offer vidcore / vidup / vidfast links: parserVIDCORE runs their player in QuickJS
    # (package quickjs), enc-dec.app is only the fallback
    from Plugins.Extensions.IPTVPlayer.tools.e2ijs import quickjs_available
    return quickjs_available() or config.plugins.iptvplayer.allow_external_resolve.value


def IsSidecarEnabled():
    # single central place hosts ask whether to create sidecar .txt/.jpg files,
    # instead of each host keeping its own copy of this config option
    return config.plugins.iptvplayer.sidecar_enabled.value


def IsMediaNamingNormalized():
    # shared toggle for every host that produces media-server friendly item
    # titles ("Show - SxxExx - Title" / "Title (Year)" / "Show - Title
    # (YYYY-MM-DD)") instead of the site's raw label - currently the mediathek
    # hosts (ARD/ZDF/ARTE/ORF/SRG), serienstream.to and hdfilme. The download
    # filename is derived from the item title, so this normalises that too.
    return config.plugins.iptvplayer.normalize_media_names.value


def GetLocalPageSize(hostDefault):
    # rows per page for the hosts that page a long list themselves (LOCAL_PAGE_SIZE); "Off" gives a size no list
    # reaches, so the host's own paging maths shows everything on one page without a "Next page" row
    value = config.plugins.iptvplayer.local_page_size.value
    if value == "0":
        return 1000000
    if value.isdigit():
        return int(value)
    return hostDefault


config.plugins.iptvplayer.usepycurl = ConfigYesNo(default=False)

config.plugins.iptvplayer.prefer_hlsdl_for_pls_with_alt_media = ConfigYesNo(default=True)

###################################################

########################################################
# Generate list of hosts options for Enabling/Disabling
########################################################


class ConfigIPTVHostOnOff(ConfigOnOff):
    def __init__(self, default=False):
        ConfigOnOff.__init__(self, default=default)


gListOfHostsNames = GetHostsList()
for hostName in gListOfHostsNames:
    try:
        # as default all hosts are enabled
        if hostName in ['ipla']:
            enabledByDefault = 'False'
        else:
            enabledByDefault = 'True'
        exec('config.plugins.iptvplayer.host' + hostName + ' = ConfigIPTVHostOnOff(default = ' + enabledByDefault + ')')
    except Exception:
        printExc(hostName)


def GetListOfHostsNames():
    global gListOfHostsNames
    return gListOfHostsNames


def IsUpdateNeededForHostsChangesCommit(enabledHostsListOld, enabledHostsList=None, hostsFromFolder=None):
    if enabledHostsList == None:
        enabledHostsList = GetEnabledHostsList()
    if hostsFromFolder == None:
        hostsFromFolder = GetHostsList(fromList=False, fromHostFolder=True)

    bRet = False
    if config.plugins.iptvplayer.remove_diabled_hosts.value and enabledHostsList != enabledHostsListOld:
        hostsFromList = GetHostsList(fromList=True, fromHostFolder=False)
        diffDisabledHostsList = set(enabledHostsListOld).difference(set(enabledHostsList))
        diffList = set(enabledHostsList).symmetric_difference(set(enabledHostsListOld))
        for hostItem in diffList:
            if hostItem in hostsFromList:
                if hostItem in diffDisabledHostsList:
                    if hostItem in hostsFromFolder:
                        # standard host has been disabled but it is still in folder
                        bRet = True
                        break
                else:
                    if hostItem not in hostsFromFolder:
                        # standard host has been enabled but it is not in folder
                        bRet = True
                        break
    if bRet:
        SetGraphicsHash("")
        SetIconsHash("")
    return bRet

###################################################


def GetOskOwnModelConfigList(indent=True):
    # the options of the "Own model" keyboard - for ConfigMenu (indented,
    # under "Virtual Keyboard type") and for E2iVKQuickSettings (the
    # keyboard's own MENU -> Settings screen), so both stay in sync.
    # The first three texts keep their old msgids, whose indent is part of
    # them and of their translations - it is stripped and added again here.
    prefix = '    ' if indent else ''
    cfg = config.plugins.iptvplayer
    list = []
    list.append(getConfigListEntry(prefix + _("    Background color").strip(), cfg.osk_background_color))
    list.append(getConfigListEntry(prefix + _("    Show suggestions").strip(), cfg.osk_allow_suggestions))
    list.append(getConfigListEntry(prefix + _("    Default suggestions provider").strip(), cfg.osk_default_suggestions))
    list.append(getConfigListEntry(prefix + _("Allow host to override suggestions provider"), cfg.osk_allow_host_suggestions))
    list.append(getConfigListEntry(prefix + _("Show search history"), cfg.osk_allow_search_history))
    list.append(getConfigListEntry(prefix + _("Remember last search entry"), cfg.osk_remember_last_search))
    list.append(getConfigListEntry(prefix + _("Show flags"), cfg.osk_show_flags))
    list.append(getConfigListEntry(prefix + _("Font size offset"), cfg.osk_font_size_offset))
    list.append(getConfigListEntry(prefix + _("Text field alignment"), cfg.osk_searchfield_align))
    return list


class E2iVKQuickSettings(ConfigBaseWidget):
    # the keyboard's options, opened from the keyboard itself (MENU)

    def __init__(self, session):
        self.list = []
        ConfigBaseWidget.__init__(self, session)

    def layoutFinished(self):
        ConfigBaseWidget.layoutFinished(self)
        self.setTitle(_("E2iPlayer - keyboard settings"))

    def runSetup(self):
        self.list = GetOskOwnModelConfigList(indent=False)
        ConfigBaseWidget.runSetup(self)


class ConfigMenu(ConfigBaseWidget):

    def __init__(self, session):
        printDBG("ConfigMenu.__init__ -------------------------------")
        self.list = []
        ConfigBaseWidget.__init__(self, session)
        # remember old
        self.showcoverOld = config.plugins.iptvplayer.showcover.value
        self.SciezkaCacheOld = config.plugins.iptvplayer.SciezkaCache.value
        self.platformOld = config.plugins.iptvplayer.plarform.value
        self.remove_diabled_hostsOld = config.plugins.iptvplayer.remove_diabled_hosts.value
        self.enabledHostsListOld = GetEnabledHostsList()
        self.hiddenConfVisible = False #EXPERT OPTIONS (last section, collapsed)
        self.basicConfVisible = True #BASIC CONFIGURATION
        self.prxyConfVisible = False #PROXIES CONFIGURATION
        self.buffConfVisible = False #BUFFERING CONFIGURATION
        self.downConfVisible = False #DOWNLOADING CONFIGURATION
        self.captConfVisible = False #CAPTCHA CONFIGURATION
        self.subtConfVisible = False #SUBTITLES CONFIGURATION
        self.playConfVisible = False #PLAYERS CONFIGURATION
        self.otherConfVisible = False #OTHER SETTINGS
        self.metaConfVisible = False #METADATA PROVIDERS
        self.torrConfVisible = False #TORRENT CONFIGURATION
        # INFO opens the info screen (BLUE pages down and is part of the
        # hidden-options code here)
        self["infoActions"] = ActionMap(["IPTVPlayerListActions"], {"info": self.keyInfo}, -2)

    def keyInfo(self):
        try:
            from Plugins.Extensions.IPTVPlayer.components.iptvplayerinfoview import OpenInfoView
            OpenInfoView(self.session)
        except Exception:
            printExc()

    def __del__(self):
        printDBG("ConfigMenu.__del__ -------------------------------")

    def __onClose(self):
        printDBG("ConfigMenu.__onClose -----------------------------")
        ConfigBaseWidget.__onClose(self)

    def layoutFinished(self):
        ConfigBaseWidget.layoutFinished(self)
        self.setTitle(_("E2iPlayer - settings"))

    @staticmethod
    def fillConfigList(list, hiddenOptions=False, basicConfVisible=True, prxyConfVisible=False, buffConfVisible=False, downConfVisible=False,
                                                  captConfVisible=False, subtConfVisible=False, playConfVisible=False, otherConfVisible=False, metaConfVisible=False,
                                                  hiddenConfVisible=True, torrConfVisible=False):
        list.append(getConfigListEntry('\\c00289496' + _("----- BASIC CONFIGURATION (OK) -----"), config.plugins.iptvplayer.basicConfVisible))
        if basicConfVisible: #BASIC CONFIGURATION
            list.append(getConfigListEntry(_("Auto check for plugin update"), config.plugins.iptvplayer.autoCheckForUpdate))
            # updates always come from the GitHub repository (GITHUB_UPDATE_REPO), also for opkg installs
            list.append(getConfigListEntry(_("Update"), config.plugins.iptvplayer.fakeUpdate))

            list.append(getConfigListEntry(_("Virtual Keyboard type"), config.plugins.iptvplayer.osk_type))
            if config.plugins.iptvplayer.osk_type.value in ('', 'own'):
                list.append(getConfigListEntry('    ' + _("Numeric keypad for numbers"), config.plugins.iptvplayer.osk_numpad))
            if config.plugins.iptvplayer.osk_type.value == 'own':
                list.extend(GetOskOwnModelConfigList(indent=True))

            list.append(getConfigListEntry(_("Platform"), config.plugins.iptvplayer.plarform))
            list.append(getConfigListEntry(_("Services configuration"), config.plugins.iptvplayer.fakeHostsList))
            list.append(getConfigListEntry(_("Remove disabled services"), config.plugins.iptvplayer.remove_diabled_hosts))
            list.append(getConfigListEntry(_("Allow watched flag to be set"), config.plugins.iptvplayer.favourites_use_watched_flag))
            if config.plugins.iptvplayer.favourites_use_watched_flag.value:
                list.append(getConfigListEntry("    " + _("The color of the viewed item"), config.plugins.iptvplayer.watched_item_color))
                list.append(getConfigListEntry("    " + _("The color of the started item"), config.plugins.iptvplayer.started_item_color))
            list.append(getConfigListEntry(_("Create sidecar files (.txt/.jpg)"), config.plugins.iptvplayer.sidecar_enabled))
            list.append(getConfigListEntry(_("Normalize item / file names (Show - SxxExx - Title)"), config.plugins.iptvplayer.normalize_media_names))
            list.append(getConfigListEntry(_("Initialize web interface (experimental)"), config.plugins.iptvplayer.IPTVWebIterface))

            list.append(getConfigListEntry(_("Disable live at plugin start"), config.plugins.iptvplayer.disable_live))
            list.append(getConfigListEntry(_("Pin protection for plugin"), config.plugins.iptvplayer.pluginProtectedByPin))
            list.append(getConfigListEntry(_("Pin protection for configuration"), config.plugins.iptvplayer.configProtectedByPin))
            # the player pin: also the pin of every protected host without an own one
            list.append(getConfigListEntry(_("Set pin code"), config.plugins.iptvplayer.fakePin))
            # the PIN protection of a host itself is set in that host's settings
            list.append(getConfigListEntry(_("Remember a host's pin until E2iPlayer is closed"), config.plugins.iptvplayer.host_pin_remember))

            list.append(getConfigListEntry(_("Skin"), config.plugins.iptvplayer.skin))
            list.append(getConfigListEntry(_("TV picture in the menus (MiniTV)"), config.plugins.iptvplayer.minitv_menus))
            if config.plugins.iptvplayer.disable_live.value:
                # no service runs then, minitv.enabled() keeps MiniTV off; ConfigNothing: this
                # settings list reads getCurrent()[1] on every row
                list.append(getConfigListEntry("    " + _('No effect while "%s" is on') % _("Disable live at plugin start"), ConfigNothing()))
            list.append(getConfigListEntry(_("Use colors"), config.plugins.iptvplayer.use_colors))
            list.append(getConfigListEntry(_("Display thumbnails"), config.plugins.iptvplayer.showcover))
            if config.plugins.iptvplayer.showcover.value:
                list.append(getConfigListEntry(_("    Allowed formats of thumbnails"), config.plugins.iptvplayer.allowedcoverformats))
                list.append(getConfigListEntry(_("    Remove thumbnails"), config.plugins.iptvplayer.deleteIcons))
            list.append(getConfigListEntry(_("Rows per page of long seasons and lists"), config.plugins.iptvplayer.local_page_size))
            #list.append(getConfigListEntry("Sortować listy?", config.plugins.iptvplayer.sortuj))
            list.append(getConfigListEntry(_("Graphic services selector"), config.plugins.iptvplayer.ListaGraficzna))
            if config.plugins.iptvplayer.ListaGraficzna.value == True:
                list.append(getConfigListEntry(_("    Enable hosts groups"), config.plugins.iptvplayer.group_hosts))
                list.append(getConfigListEntry(_("    Service icon size"), config.plugins.iptvplayer.IconsSize))
                list.append(getConfigListEntry(_("    Number of rows"), config.plugins.iptvplayer.numOfRow))
                list.append(getConfigListEntry(_("    Number of columns"), config.plugins.iptvplayer.numOfCol))

            list.append(getConfigListEntry(_("Use the PyCurl for HTTP(S) requests"), config.plugins.iptvplayer.usepycurl))
            list.append(getConfigListEntry(_("https - validate SSL certificates"), config.plugins.iptvplayer.httpssslcertvalidation))
            list.append(getConfigListEntry(_("Allow external link-decryption service (enc-dec.app)"), config.plugins.iptvplayer.allow_external_resolve))

        list.append(getConfigListEntry('\\c00289496' + _("----- PROXIES CONFIGURATION (OK) -----"), config.plugins.iptvplayer.prxyConfVisible))
        if prxyConfVisible: #PROXIES CONFIGURATION
            for slot, label, cfg in GetAlternativeProxyList():
                list.append(getConfigListEntry(label, cfg))
            list.append(getConfigListEntry(_("Polish proxy server url"), config.plugins.iptvplayer.proxyurl))
            list.append(getConfigListEntry(_("German proxy server url"), config.plugins.iptvplayer.german_proxyurl))
            list.append(getConfigListEntry(_("Russian proxy server url"), config.plugins.iptvplayer.russian_proxyurl))
            list.append(getConfigListEntry(_("Ukrainian proxy server url"), config.plugins.iptvplayer.ukrainian_proxyurl))

            list.append(getConfigListEntry(_("Folder for cache data"), config.plugins.iptvplayer.SciezkaCache))
            list.append(getConfigListEntry(_("Folder for temporary data"), config.plugins.iptvplayer.NaszaTMP))

        list.append(getConfigListEntry('\\c00289496' + _("----- BUFFERING CONFIGURATION (OK) -----"), config.plugins.iptvplayer.buffConfVisible))
        if buffConfVisible: #BUFFERING CONFIGURATION
            list.append(getConfigListEntry(_("[HTTP] buffering"), config.plugins.iptvplayer.buforowanie))
            list.append(getConfigListEntry(_("[HLS/M3U8] buffering"), config.plugins.iptvplayer.buforowanie_m3u8))
            list.append(getConfigListEntry(_("[RTMP] buffering (rtmpdump required)"), config.plugins.iptvplayer.buforowanie_rtmp))

            if config.plugins.iptvplayer.buforowanie.value or config.plugins.iptvplayer.buforowanie_m3u8.value or config.plugins.iptvplayer.buforowanie_rtmp.value:
                list.append(getConfigListEntry(_("    Video buffer size [MB]"), config.plugins.iptvplayer.requestedBuffSize))
                list.append(getConfigListEntry(_("    Audio buffer size [KB]"), config.plugins.iptvplayer.requestedAudioBuffSize))
                list.append(getConfigListEntry(_("Buffering location"), config.plugins.iptvplayer.bufferingPath))

        list.append(getConfigListEntry('\\c00289496' + _("----- DOWNLOADING CONFIGURATION (OK) -----"), config.plugins.iptvplayer.downConfVisible))
        if downConfVisible: #DOWNLOADING CONFIGURATION
            list.append(getConfigListEntry(_("Downloads location"), config.plugins.iptvplayer.NaszaSciezka))
            list.append(getConfigListEntry(_("Start download manager per default"), config.plugins.iptvplayer.IPTVDMRunAtStart))
            list.append(getConfigListEntry(_("Show download manager after adding new item"), config.plugins.iptvplayer.IPTVDMShowAfterAdd))
            list.append(getConfigListEntry(_("Show download notification"), config.plugins.iptvplayer.IPTVDMShowNotification))
            list.append(getConfigListEntry(_("Number of downloaded files simultaneously"), config.plugins.iptvplayer.IPTVDMMaxDownloadItem))
            list.append(getConfigListEntry(_("File format of HLS (M3U8) downloads"), config.plugins.iptvplayer.hls_out_container))
            list.append(getConfigListEntry(_("File format of single video files (FFmpeg)"), config.plugins.iptvplayer.file_out_container))
            list.append(getConfigListEntry(_("File format of DASH (MPD) downloads"), config.plugins.iptvplayer.dash_out_container))
            list.append(getConfigListEntry(_("All audio tracks of an HLS stream into the file"), config.plugins.iptvplayer.download_all_audio))
            list.append(getConfigListEntry(_("Subtitles"), config.plugins.iptvplayer.download_subtitles))
            list.append(getConfigListEntry(_("Subtitle languages"), config.plugins.iptvplayer.download_subtitles_lang))

            list.append(getConfigListEntry(_("%s e-mail") % ('My JDownloader'), config.plugins.iptvplayer.myjd_login))
            list.append(getConfigListEntry(_("%s password") % ('My JDownloader'), config.plugins.iptvplayer.myjd_password))
            list.append(getConfigListEntry(_("%s device name") % ('My JDownloader'), config.plugins.iptvplayer.myjd_jdname))

        list.append(getConfigListEntry('\\c00289496' + _("----- CAPTCHA CONFIGURATION (OK) -----"), config.plugins.iptvplayer.captConfVisible))
        if captConfVisible: #CAPTCHA CONFIGURATION
            list.append(getConfigListEntry(_("Default captcha bypass"), config.plugins.iptvplayer.captcha_bypass))
            list.append(getConfigListEntry(_("MyE2i extension: increase security"), config.plugins.iptvplayer.mye2i_security))
            list.append(getConfigListEntry(_("%s API KEY") % 'https://9kw.eu/', config.plugins.iptvplayer.api_key_9kweu))
            list.append(getConfigListEntry(_("%s API KEY") % 'http://2captcha.com/', config.plugins.iptvplayer.api_key_2captcha))

        list.append(getConfigListEntry('\\c00289496' + _("----- SUBTITLES CONFIGURATION (OK) -----"), config.plugins.iptvplayer.subtConfVisible))
        if subtConfVisible: #SUBTITLES CONFIGURATION
            list.append(getConfigListEntry(_("Use subtitles parser extension if available"), config.plugins.iptvplayer.useSubtitlesParserExtension))
            list.append(getConfigListEntry("http://opensubtitles.org/ " + _("login"), config.plugins.iptvplayer.opensuborg_login))
            list.append(getConfigListEntry("http://opensubtitles.org/ " + _("password"), config.plugins.iptvplayer.opensuborg_password))
            list.append(getConfigListEntry("https://www.opensubtitles.com/ " + _("API Key"), config.plugins.iptvplayer.opensubcom_apikey))
            list.append(getConfigListEntry("https://www.opensubtitles.com/ " + _("login"), config.plugins.iptvplayer.opensubcom_login))
            list.append(getConfigListEntry("https://www.opensubtitles.com/ " + _("password"), config.plugins.iptvplayer.opensubcom_password))
            list.append(getConfigListEntry("http://napisy24.pl/ " + _("login"), config.plugins.iptvplayer.napisy24pl_login))
            list.append(getConfigListEntry("http://napisy24.pl/ " + _("password"), config.plugins.iptvplayer.napisy24pl_password))

            list.append(getConfigListEntry("http://vk.com/ " + _("login"), config.plugins.iptvplayer.vkcom_login))
            list.append(getConfigListEntry("http://vk.com/ " + _("password"), config.plugins.iptvplayer.vkcom_password))

            list.append(getConfigListEntry("http://1fichier.com/ " + _("e-mail"), config.plugins.iptvplayer.fichiercom_login))
            list.append(getConfigListEntry("http://1fichier.com/ " + _("password"), config.plugins.iptvplayer.fichiercom_password))

        list.append(getConfigListEntry('\\c00289496' + _("----- PLAYERS CONFIGURATION (OK) -----"), config.plugins.iptvplayer.playConfVisible))
        if playConfVisible: #PLAYERS CONFIGURATION
            players = []
            bufferingMode = config.plugins.iptvplayer.buforowanie.value or config.plugins.iptvplayer.buforowanie_m3u8.value or config.plugins.iptvplayer.buforowanie_rtmp.value
            if 'sh4' == config.plugins.iptvplayer.plarform.value:
                list.append(getConfigListEntry(_("First movie player without buffering mode"), config.plugins.iptvplayer.defaultSH4MoviePlayer0))
                players.append(config.plugins.iptvplayer.defaultSH4MoviePlayer0)
                list.append(getConfigListEntry(_("Second movie player without buffering mode"), config.plugins.iptvplayer.alternativeSH4MoviePlayer0))
                players.append(config.plugins.iptvplayer.alternativeSH4MoviePlayer0)

                list.append(getConfigListEntry(_("First movie player in buffering mode"), config.plugins.iptvplayer.defaultSH4MoviePlayer))
                players.append(config.plugins.iptvplayer.defaultSH4MoviePlayer)
                list.append(getConfigListEntry(_("Second movie player in buffering mode"), config.plugins.iptvplayer.alternativeSH4MoviePlayer))
                players.append(config.plugins.iptvplayer.alternativeSH4MoviePlayer)

            elif 'mipsel' == config.plugins.iptvplayer.plarform.value:
                list.append(getConfigListEntry(_("First movie player without buffering mode"), config.plugins.iptvplayer.defaultMIPSELMoviePlayer0))
                players.append(config.plugins.iptvplayer.defaultMIPSELMoviePlayer0)
                list.append(getConfigListEntry(_("Second movie player without buffering mode"), config.plugins.iptvplayer.alternativeMIPSELMoviePlayer0))
                players.append(config.plugins.iptvplayer.alternativeMIPSELMoviePlayer0)

                list.append(getConfigListEntry(_("First movie player in buffering mode"), config.plugins.iptvplayer.defaultMIPSELMoviePlayer))
                players.append(config.plugins.iptvplayer.defaultMIPSELMoviePlayer)
                list.append(getConfigListEntry(_("Second movie player in buffering mode"), config.plugins.iptvplayer.alternativeMIPSELMoviePlayer))
                players.append(config.plugins.iptvplayer.alternativeMIPSELMoviePlayer)

            elif 'i686' == config.plugins.iptvplayer.plarform.value:
                list.append(getConfigListEntry(_("First movie player without buffering mode"), config.plugins.iptvplayer.defaultI686MoviePlayer0))
                players.append(config.plugins.iptvplayer.defaultI686MoviePlayer0)
                list.append(getConfigListEntry(_("Second movie player without buffering mode"), config.plugins.iptvplayer.alternativeI686MoviePlayer0))
                players.append(config.plugins.iptvplayer.alternativeI686MoviePlayer0)

                list.append(getConfigListEntry(_("First movie player in buffering mode"), config.plugins.iptvplayer.defaultI686MoviePlayer))
                players.append(config.plugins.iptvplayer.defaultI686MoviePlayer)
                list.append(getConfigListEntry(_("Second movie player in buffering mode"), config.plugins.iptvplayer.alternativeI686MoviePlayer))
                players.append(config.plugins.iptvplayer.alternativeI686MoviePlayer)

            elif 'armv7' == config.plugins.iptvplayer.plarform.value:
                list.append(getConfigListEntry(_("First movie player without buffering mode"), config.plugins.iptvplayer.defaultARMV7MoviePlayer0))
                players.append(config.plugins.iptvplayer.defaultARMV7MoviePlayer0)
                list.append(getConfigListEntry(_("Second movie player without buffering mode"), config.plugins.iptvplayer.alternativeARMV7MoviePlayer0))
                players.append(config.plugins.iptvplayer.alternativeARMV7MoviePlayer0)

                list.append(getConfigListEntry(_("First movie player in buffering mode"), config.plugins.iptvplayer.defaultARMV7MoviePlayer))
                players.append(config.plugins.iptvplayer.defaultARMV7MoviePlayer)
                list.append(getConfigListEntry(_("Second movie player in buffering mode"), config.plugins.iptvplayer.alternativeARMV7MoviePlayer))
                players.append(config.plugins.iptvplayer.alternativeARMV7MoviePlayer)
            elif 'armv5t' == config.plugins.iptvplayer.plarform.value:
                list.append(getConfigListEntry(_("First movie player without buffering mode"), config.plugins.iptvplayer.defaultARMV5TMoviePlayer0))
                players.append(config.plugins.iptvplayer.defaultARMV5TMoviePlayer0)
                list.append(getConfigListEntry(_("Second movie player without buffering mode"), config.plugins.iptvplayer.alternativeARMV5TMoviePlayer0))
                players.append(config.plugins.iptvplayer.alternativeARMV5TMoviePlayer0)

                list.append(getConfigListEntry(_("First movie player in buffering mode"), config.plugins.iptvplayer.defaultARMV5TMoviePlayer))
                players.append(config.plugins.iptvplayer.defaultARMV5TMoviePlayer)
                list.append(getConfigListEntry(_("Second movie player in buffering mode"), config.plugins.iptvplayer.alternativeARMV5TMoviePlayer))
                players.append(config.plugins.iptvplayer.alternativeARMV5TMoviePlayer)

            else:
                list.append(getConfigListEntry(_("Movie player"), config.plugins.iptvplayer.NaszPlayer))

            playersValues = [player.value for player in players]
            if 'exteplayer' in playersValues or 'extgstplayer' in playersValues or 'auto' in playersValues:
                list.append(getConfigListEntry(_("External movie player config"), config.plugins.iptvplayer.fakExtMoviePlayerList))

        list.append(getConfigListEntry('\\c00289496' + _("----- METADATA PROVIDERS (OK) -----"), config.plugins.iptvplayer.metaConfVisible))
        if metaConfVisible: #METADATA PROVIDERS - libs/moviemeta.py, asked in this order until one knows the title
            cp = config.plugins.iptvplayer
            list.append(getConfigListEntry(_("Language of the details (TMDb, IMDb)"), cp.meta_language))
            list.append(getConfigListEntry(_("Use TMDb"), cp.meta_tmdb))
            if cp.meta_tmdb.value:
                list.append(getConfigListEntry("    " + _("TMDb API key (free at themoviedb.org)"), cp.meta_tmdb_apikey))
            list.append(getConfigListEntry(_("Use IMDb (no key)"), cp.meta_imdb))
            list.append(getConfigListEntry(_("Use TVmaze for series (no key, English)"), cp.meta_tvmaze))
            list.append(getConfigListEntry(_("Use Cinemeta (no key, English)"), cp.meta_cinemeta))
            list.append(getConfigListEntry(_("Use OMDb"), cp.meta_omdb))
            if cp.meta_omdb.value:
                list.append(getConfigListEntry("    " + _("OMDb API key (free at omdbapi.com)"), cp.meta_omdb_apikey))
            list.append(getConfigListEntry(_("Use 16:9 pictures (per episode) instead of the portrait poster"), cp.meta_images_169))
            # MENU -> "Trailer" (components/iptvtrailer.py): TMDb with the key above, else a YouTube search
            list.append(getConfigListEntry(_("Trailer language"), cp.trailer_language))
            list.append(getConfigListEntry(_("Words added to the trailer search (empty = automatic)"), cp.trailer_search_suffix))
            list.append(getConfigListEntry(_("Play the first trailer at once"), cp.trailer_autoplay))

        list.append(getConfigListEntry('\\c00289496' + _("----- TORRENT CONFIGURATION (OK) -----"), config.plugins.iptvplayer.torrConfVisible))
        if torrConfVisible: #TORRENT CONFIGURATION - libs/torrserver.py
            cp = config.plugins.iptvplayer
            list.append(getConfigListEntry(_("Play torrents with TorrServer"), cp.torrserver_enabled))
            if cp.torrserver_enabled.value:
                list.append(getConfigListEntry("    " + _("TorrServer binary (OK = choose, empty = search automatically)"), cp.torrserver_path))
                list.append(getConfigListEntry("    " + _("TorrServer port"), cp.torrserver_port))
                list.append(getConfigListEntry("    " + _("TorrServer web interface in the home network"), cp.torrserver_lan))
                list.append(getConfigListEntry("    " + _("Cache location"), cp.torrserver_cache_location))
                if cp.torrserver_cache_location.value == "disk":
                    list.append(getConfigListEntry("        " + _("Cache folder"), cp.torrserver_cache_dir))
                    list.append(getConfigListEntry("        " + _("Cache size on disk"), cp.torrserver_disk_cache))
                    list.append(getConfigListEntry("        " + _("Delete the cache when the torrent is closed"), cp.torrserver_remove_cache))
                else:
                    list.append(getConfigListEntry("        " + _("Cache size in RAM"), cp.torrserver_cache))
                list.append(getConfigListEntry("    " + _("Fill cache before playback"), cp.torrserver_preload))
                list.append(getConfigListEntry("    " + _("Read ahead (share of the cache)"), cp.torrserver_readahead))
                list.append(getConfigListEntry("    " + _("Connections per torrent"), cp.torrserver_connections))
                list.append(getConfigListEntry("    " + _("Download speed limit"), cp.torrserver_dl_limit))
                list.append(getConfigListEntry("    " + _("Allow upload to other peers (seeding)"), cp.torrserver_upload))
                if cp.torrserver_upload.value:
                    list.append(getConfigListEntry("        " + _("Upload speed limit"), cp.torrserver_ul_limit))
                list.append(getConfigListEntry("    " + _("Encrypted connections only"), cp.torrserver_encrypt))
                list.append(getConfigListEntry("    " + _("Close an unused torrent after"), cp.torrserver_timeout))
                list.append(getConfigListEntry("    " + _("DLNA server of TorrServer"), cp.torrserver_dlna))
                list.append(getConfigListEntry("    " + _("Stop TorrServer when E2iPlayer is closed"), cp.torrserver_stop_on_exit))

        list.append(getConfigListEntry('\\c00289496' + _("----- OTHER SETTINGS (OK) -----"), config.plugins.iptvplayer.otherConfVisible))
        if otherConfVisible: #OTHER SETTINGS
            list.append(getConfigListEntry(_("Autoplay start delay"), config.plugins.iptvplayer.autoplay_start_delay))
            list.append(getConfigListEntry(_("The number of items in the search history"), config.plugins.iptvplayer.search_history_size))
            list.append(getConfigListEntry(_("Remember last search history selection"), config.plugins.iptvplayer.rememberHistorySelection))
            list.append(getConfigListEntry(_("T9 letter jump in lists"), config.plugins.iptvplayer.enableT9MainList))
            list.append(getConfigListEntry(_("Block wmv files"), config.plugins.iptvplayer.ZablokujWMV))
            list.append(getConfigListEntry(_("Show IPTVPlayer in extension list"), config.plugins.iptvplayer.showinextensions))
            list.append(getConfigListEntry(_("Show IPTVPlayer in main menu"), config.plugins.iptvplayer.showinMainMenu))
            list.append(getConfigListEntry(_("Show update icon in service selection menu"), config.plugins.iptvplayer.AktualizacjaWmenu))
            list.append(getConfigListEntry(_("Debug logs"), config.plugins.iptvplayer.debugprint))
            list.append(getConfigListEntry(_("Allow downgrade"), config.plugins.iptvplayer.downgradePossible))

        if hiddenOptions:
            list.append(getConfigListEntry('\\c00289496' + _("----- EXPERT OPTIONS (OK) -----"), config.plugins.iptvplayer.hiddenConfVisible))
        if hiddenOptions and hiddenConfVisible: #EXPERT OPTIONS
            list.append(getConfigListEntry(_("Last checked version"), config.plugins.iptvplayer.updateLastCheckedVersion))
            list.append(getConfigListEntry(_("Show all version in the update menu"), config.plugins.iptvplayer.hiddenAllVersionInUpdate))
            list.append(getConfigListEntry(_("VFD set current title:"), config.plugins.iptvplayer.set_curr_title))
            list.append(getConfigListEntry(_("Write current title to file:"), config.plugins.iptvplayer.curr_title_file))
            list.append(getConfigListEntry(_("The default aspect ratio for the external player"), config.plugins.iptvplayer.hidden_ext_player_def_aspect_ratio))

            list.append(getConfigListEntry(_("%s path") % "exteplayer3", config.plugins.iptvplayer.exteplayer3path))
            list.append(getConfigListEntry(_("%s path") % "gstplayer", config.plugins.iptvplayer.gstplayerpath))
            list.append(getConfigListEntry(_("%s path") % "wget", config.plugins.iptvplayer.wgetpath))
            list.append(getConfigListEntry(_("%s path") % "rtmpdump", config.plugins.iptvplayer.rtmpdumppath))
            list.append(getConfigListEntry(_("%s path") % "hlsdl", config.plugins.iptvplayer.hlsdlpath))
            list.append(getConfigListEntry(_("%s path") % "cmdwrap", config.plugins.iptvplayer.cmdwrappath))
            list.append(getConfigListEntry(_("%s path") % "duk", config.plugins.iptvplayer.dukpath))
            list.append(getConfigListEntry(_("%s path") % "f4mdump", config.plugins.iptvplayer.f4mdumppath))
            list.append(getConfigListEntry(_("%s path") % "uchardet", config.plugins.iptvplayer.uchardetpath))
            list.append(getConfigListEntry(_("%s path") % "lsdir", config.plugins.iptvplayer.lsdirpath))
            list.append(getConfigListEntry(_("%s path") % "ffmpeg", config.plugins.iptvplayer.ffmpegpath))
            list.append(getConfigListEntry(_("%s path") % "ffprobe", config.plugins.iptvplayer.ffprobepath))
            list.append(getConfigListEntry(_("%s path") % "qjs", config.plugins.iptvplayer.qjspath))
            list.append(getConfigListEntry(_("%s path") % "curlimpersonate", config.plugins.iptvplayer.curlimpersonatepath))
            list.append(getConfigListEntry(_("MIPS floating point architecture"), config.plugins.iptvplayer.plarformfpuabi))
            list.append(getConfigListEntry(_("E2iPlayer auto start at Enigma2 start"), config.plugins.iptvplayer.plugin_autostart))
            list.append(getConfigListEntry(_("Auto start method"), config.plugins.iptvplayer.plugin_autostart_method))
            list.append(getConfigListEntry(_("Prefer hlsdl for playlist with alt. media"), config.plugins.iptvplayer.prefer_hlsdl_for_pls_with_alt_media))
            list.append(getConfigListEntry(_("Hosts List Type-NOT FINISHED"), config.plugins.iptvplayer.hostsListType))

    def runSetup(self):
        self.list = []
        ConfigMenu.fillConfigList(self.list, True, self.basicConfVisible, self.prxyConfVisible, self.buffConfVisible, self.downConfVisible,
                                                                             self.captConfVisible, self.subtConfVisible, self.playConfVisible, self.otherConfVisible, self.metaConfVisible,
                                                                             self.hiddenConfVisible, self.torrConfVisible)
        ConfigBaseWidget.runSetup(self)

    def onSelectionChanged(self):
        currItem = self["config"].getCurrent()[1]
        if currItem in [config.plugins.iptvplayer.fakePin, config.plugins.iptvplayer.fakeUpdate, config.plugins.iptvplayer.fakeHostsList, config.plugins.iptvplayer.fakExtMoviePlayerList]:
            self.isOkEnabled = True
            self.isSelectable = False
            self.setOKLabel()
        else:
            ConfigBaseWidget.onSelectionChanged(self)

    def keyUpdate(self):
        printDBG("ConfigMenu.keyUpdate")
        if self.isChanged():
            self.askForSave(self.doUpdate, self.doUpdate)
        else:
            self.doUpdate()

    def doUpdate(self, forced=False):
        printDBG("ConfigMenu.doUpdate")
        if not forced:
            self.session.open(IPTVUpdateWindow, UpdateMainAppImpl(self.session))
        else:
            self.session.openWithCallback(self.closeAfterUpdate, IPTVUpdateWindow, UpdateMainAppImpl(self.session, allowTheSameVersion=True))

    def closeAfterUpdate(self, arg1=None, arg2=None):
        self.close()

    def save(self):
        ConfigBaseWidget.save(self)
        if self.showcoverOld != config.plugins.iptvplayer.showcover.value or \
           self.SciezkaCacheOld != config.plugins.iptvplayer.SciezkaCache.value:
           pass
           # plugin must be restarted if we wont to this options take effect
        if self.platformOld != config.plugins.iptvplayer.plarform.value:
            # the setup runs again when the settings are closed (iptvplayerwidget.configCallback)
            config.plugins.iptvplayer.setupversion.value = ""
            config.plugins.iptvplayer.setupversion.save()
            IPTVPlayerNeedInit(True)
        # our TorrServer follows the saved torrent configuration at once (not only with the next torrent link)
        try:
            from Plugins.Extensions.IPTVPlayer.libs import torrserver
            torrserver.applyConfigInBackground()
        except Exception:
            printExc()

    def getMessageBeforeClose(self, afterSave):
        needPluginUpdate = False
        if afterSave and config.plugins.iptvplayer.ListaGraficzna.value and 0 == GetAvailableIconSize(False):
            needPluginUpdate = True
        else:
            enabledHostsList = GetEnabledHostsList()
            hostsFromFolder = GetHostsList(fromList=False, fromHostFolder=True)
            if self.remove_diabled_hostsOld != config.plugins.iptvplayer.remove_diabled_hosts.value:
                if config.plugins.iptvplayer.remove_diabled_hosts.value:
                    for folderItem in hostsFromFolder:
                        if folderItem in enabledHostsList:
                            continue
                        else:
                            # there is host file which is not enabled,
                            # so we need perform update to remove it
                            needPluginUpdate = True
                            break
                else:
                    hostsFromList = GetHostsList(fromList=True, fromHostFolder=False)
                    if not set(hostsFromList).issubset(set(hostsFromFolder)):
                        # there is missing hosts files, we need updated does not matter
                        # if these hosts are enabled or disabled
                        needPluginUpdate = True
            elif IsUpdateNeededForHostsChangesCommit(self.enabledHostsListOld, enabledHostsList, hostsFromFolder):
                needPluginUpdate = True

        if needPluginUpdate:
            SetGraphicsHash("")
            SetIconsHash("")

        if not needPluginUpdate and config.plugins.iptvplayer.IPTVWebIterface.value != IsWebInterfaceModuleAvailable(True):
            needPluginUpdate = True

        if needPluginUpdate:
            return _('Some changes will be applied only after plugin update.\nDo you want to perform update now?')
        else:
            return ''

    def performCloseWithMessage(self, afterSave=True):
        message = self.getMessageBeforeClose(afterSave)
        if message == '':
            self.close()
        else:
            self.session.openWithCallback(self.closeAfterMessage, MessageBox, text=message, type=MessageBox.TYPE_YESNO)

    def closeAfterMessage(self, arg=None):
        if arg:
            self.doUpdate(True)
        else:
            self.close()

    def keyOK(self):
        curIndex = self["config"].getCurrentIndex()
        currItem = self["config"].list[curIndex][1]
        if currItem is config.plugins.iptvplayer.torrserver_path:
            self._chooseTorrServerBinary(curIndex, currItem)
        elif isinstance(currItem, ConfigDirectory):
            def SetDirPathCallBack(curIndex, newPath):
                if None != newPath:
                    self["config"].list[curIndex][1].value = newPath
            self.session.openWithCallback(boundFunction(SetDirPathCallBack, curIndex), IPTVDirectorySelectorWidget, currDir=currItem.value, title=_("Select directory"))
        elif config.plugins.iptvplayer.fakePin == currItem:
            self.changePin(start=True)
        elif config.plugins.iptvplayer.fakeUpdate == currItem:
            self.keyUpdate()
        elif config.plugins.iptvplayer.fakeHostsList == currItem:
            self.hostsList()
        elif config.plugins.iptvplayer.fakExtMoviePlayerList == currItem:
            self.extMoviePlayerList()
        elif config.plugins.iptvplayer.hiddenConfVisible == currItem:
            self.hiddenConfVisible = not self.hiddenConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.basicConfVisible == currItem:
            self.basicConfVisible = not self.basicConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.prxyConfVisible == currItem:
            self.prxyConfVisible = not self.prxyConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.buffConfVisible == currItem:
            self.buffConfVisible = not self.buffConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.downConfVisible == currItem:
            self.downConfVisible = not self.downConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.captConfVisible == currItem:
            self.captConfVisible = not self.captConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.subtConfVisible == currItem:
            self.subtConfVisible = not self.subtConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.playConfVisible == currItem:
            self.playConfVisible = not self.playConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.otherConfVisible == currItem:
            self.otherConfVisible = not self.otherConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.metaConfVisible == currItem:
            self.metaConfVisible = not self.metaConfVisible
            self.runSetup()
        elif config.plugins.iptvplayer.torrConfVisible == currItem:
            self.torrConfVisible = not self.torrConfVisible
            self.runSetup()
        else:
            ConfigBaseWidget.keyOK(self)

    def _chooseTorrServerBinary(self, curIndex, currItem):
        # the binary is picked in a file browser (only TorrServer* files are listed) instead of being typed;
        # with a path already set, "search automatically" empties it again
        def setPath(newPath):
            if newPath is not None:
                self["config"].list[curIndex][1].value = newPath

        def browse():
            currDir = os_path.dirname(currItem.value.strip())
            if not os_path.isdir(currDir):
                currDir = "/usr/bin/"
            self.session.openWithCallback(setPath, IPTVFileSelectorWidget, currDir, _("Select the TorrServer binary"), re.compile(r"^torrserver", re.IGNORECASE))

        def choice(ret):
            if ret is not None:
                if ret[1] == "browse":
                    browse()
                else:
                    setPath("")

        if not currItem.value.strip():
            browse()
            return
        options = [(_("Choose the TorrServer binary"), "browse"), (_("Search automatically"), "auto")]
        self.session.openWithCallback(choice, ChoiceBox, title=currItem.value, list=options)

    def changeSubOptions(self):
        # every value change comes here (LEFT/RIGHT and OK on a yes/no row): the two options that need a
        # confirmation ask for it, otherwise they go back off
        ConfigBaseWidget.changeSubOptions(self)
        self._confirmExternalResolve()
        self._confirmTorrentPlayback()

    def _confirmTorrentPlayback(self):
        # switching torrent playback on needs a "yes" to the warning, otherwise it goes back off
        try:
            current = self["config"].getCurrent()
            cfg = config.plugins.iptvplayer.torrserver_enabled
            if not current or len(current) < 2 or current[1] is not cfg or not cfg.value:
                return

            def answer(ret):
                if not ret:
                    cfg.value = False
                    self.runSetup()
                    return
                # TorrServer is in no image feed: without the binary the user is told what to install
                try:
                    from Plugins.Extensions.IPTVPlayer.libs import torrserver
                    if not torrserver.findBinary():
                        self.session.open(MessageBox, torrserver.installHint(), type=MessageBox.TYPE_INFO)
                except Exception:
                    printExc()

            self.session.openWithCallback(answer, MessageBox, GetTorrentWarning() + "\n\n" + _("Switch on torrent playback?"), type=MessageBox.TYPE_YESNO, default=False)
        except Exception:
            printExc()

    def _confirmExternalResolve(self):
        # fires only when the "Allow external link-decryption service" row was
        # just switched ON - shows an info screen, then a separate yes/no
        # confirmation, and flips the option back off unless the user confirms.
        try:
            cur = self["config"].getCurrent()
            if not cur or len(cur) < 2 or cur[1] is not config.plugins.iptvplayer.allow_external_resolve:
                return
            if not config.plugins.iptvplayer.allow_external_resolve.value:
                return

            def revert(confirmed):
                if not confirmed:
                    config.plugins.iptvplayer.allow_external_resolve.value = False
                    self.runSetup()

            def askConfirm(unused=None):
                self.session.openWithCallback(
                    revert, MessageBox,
                    text=_("Send data to enc-dec.app on every link resolve?"),
                    type=MessageBox.TYPE_YESNO, default=False)

            info = _("Some link resolvers ('VidEasy', 'VidCore/VidFast', 'VidLink', "
                     "'Peachify') cannot decrypt their links on the receiver.\n\n"
                     "With this option ON, every time you open one of them E2iPlayer "
                     "sends the site's encrypted stream token - which contains the "
                     "TMDb id of the movie or episode you are opening - to the "
                     "third-party web service enc-dec.app (operated by a private "
                     "individual). That server then sees the id and your IP address "
                     "on each play. Nothing else is transmitted.\n\n"
                     "Leave this OFF if you do not want that.")
            self.session.openWithCallback(askConfirm, MessageBox, text=info, type=MessageBox.TYPE_INFO)
        except Exception:
            printExc()

    def getSubOptionsList(self):
        tab = [config.plugins.iptvplayer.buforowanie,
              config.plugins.iptvplayer.buforowanie_m3u8,
              config.plugins.iptvplayer.buforowanie_rtmp,
              config.plugins.iptvplayer.showcover,
              config.plugins.iptvplayer.ListaGraficzna,
              config.plugins.iptvplayer.plarform,
              config.plugins.iptvplayer.osk_type,
              config.plugins.iptvplayer.favourites_use_watched_flag,
              config.plugins.iptvplayer.meta_tmdb,
              config.plugins.iptvplayer.meta_omdb,
              config.plugins.iptvplayer.torrserver_enabled,
              config.plugins.iptvplayer.torrserver_cache_location,
              config.plugins.iptvplayer.torrserver_upload,
              ]
        players = []
        if 'sh4' == config.plugins.iptvplayer.plarform.value:
            players.append(config.plugins.iptvplayer.defaultSH4MoviePlayer0)
            players.append(config.plugins.iptvplayer.alternativeSH4MoviePlayer0)
            players.append(config.plugins.iptvplayer.defaultSH4MoviePlayer)
            players.append(config.plugins.iptvplayer.alternativeSH4MoviePlayer)
        elif 'mipsel' == config.plugins.iptvplayer.plarform.value:
            players.append(config.plugins.iptvplayer.defaultMIPSELMoviePlayer0)
            players.append(config.plugins.iptvplayer.alternativeMIPSELMoviePlayer0)
            players.append(config.plugins.iptvplayer.defaultMIPSELMoviePlayer)
            players.append(config.plugins.iptvplayer.alternativeMIPSELMoviePlayer)
        elif 'armv7' == config.plugins.iptvplayer.plarform.value:
            players.append(config.plugins.iptvplayer.defaultARMV7MoviePlayer0)
            players.append(config.plugins.iptvplayer.alternativeARMV7MoviePlayer0)
            players.append(config.plugins.iptvplayer.defaultARMV7MoviePlayer)
            players.append(config.plugins.iptvplayer.alternativeARMV7MoviePlayer)
        elif 'armv5t' == config.plugins.iptvplayer.plarform.value:
            players.append(config.plugins.iptvplayer.defaultARMV5TMoviePlayer0)
            players.append(config.plugins.iptvplayer.alternativeARMV5TMoviePlayer0)
            players.append(config.plugins.iptvplayer.defaultARMV5TMoviePlayer)
            players.append(config.plugins.iptvplayer.alternativeARMV5TMoviePlayer)
        elif 'i686' == config.plugins.iptvplayer.plarform.value:
            players.append(config.plugins.iptvplayer.defaultI686MoviePlayer0)
            players.append(config.plugins.iptvplayer.alternativeI686MoviePlayer0)
            players.append(config.plugins.iptvplayer.defaultI686MoviePlayer)
            players.append(config.plugins.iptvplayer.alternativeI686MoviePlayer)
        else:
            players.append(config.plugins.iptvplayer.NaszPlayer)
        tab.extend(players)
        return tab

    def changePin(self, pin=None, start=False):
        # 'PUT_OLD_PIN', 'PUT_NEW_PIN', 'CONFIRM_NEW_PIN'
        if True == start:
            self.changingPinState = 'PUT_OLD_PIN'
            self.session.openWithCallback(self.changePin, IPTVPinWidget, title=_("Enter old pin"))
        else:
            if pin == None:
                return
            if 'PUT_OLD_PIN' == self.changingPinState:
                if pin == config.plugins.iptvplayer.pin.value:
                    self.changingPinState = 'PUT_NEW_PIN'
                    self.session.openWithCallback(self.changePin, IPTVPinWidget, title=_("Enter new pin"))
                else:
                    self.session.open(MessageBox, _("Pin incorrect!"), type=MessageBox.TYPE_INFO, timeout=5)
            elif 'PUT_NEW_PIN' == self.changingPinState:
                self.newPin = pin
                self.changingPinState = 'CONFIRM_NEW_PIN'
                self.session.openWithCallback(self.changePin, IPTVPinWidget, title=_("Confirm new pin"))
            elif 'CONFIRM_NEW_PIN' == self.changingPinState:
                if self.newPin == pin:
                    config.plugins.iptvplayer.pin.value = pin
                    config.plugins.iptvplayer.pin.save()
                    configfile.save()
                    self.session.open(MessageBox, _("Pin has been changed."), type=MessageBox.TYPE_INFO, timeout=5)
                else:
                    self.session.open(MessageBox, _("Confirmation error."), type=MessageBox.TYPE_INFO, timeout=5)

    def hostsList(self):
        self.session.open(ConfigHostsMenu, GetListOfHostsNames())

    def extMoviePlayerList(self):
        self.session.open(ConfigExtMoviePlayer)


def GetMoviePlayer(buffering=False, useAlternativePlayer=False):
    printDBG("GetMoviePlayer buffering[%r], useAlternativePlayer[%r]" % (buffering, useAlternativePlayer))
    # select movie player

    availablePlayers = []
    if config.plugins.iptvplayer.plarform.value in ['sh4', 'mipsel', 'armv7', 'armv5t'] and IsExecutable(config.plugins.iptvplayer.exteplayer3path.value):
        availablePlayers.append('exteplayer')
    if IsExecutable(config.plugins.iptvplayer.gstplayerpath.value): #config.plugins.iptvplayer.plarform.value in ['sh4', 'mipsel', 'i686'] and
        availablePlayers.append('extgstplayer')
    availablePlayers.append('mini')
    availablePlayers.append('standard')

    player = None
    alternativePlayer = None

    if 'sh4' == config.plugins.iptvplayer.plarform.value:
        if buffering:
            player = config.plugins.iptvplayer.defaultSH4MoviePlayer
            alternativePlayer = config.plugins.iptvplayer.alternativeSH4MoviePlayer
        else:
            player = config.plugins.iptvplayer.defaultSH4MoviePlayer0
            alternativePlayer = config.plugins.iptvplayer.alternativeSH4MoviePlayer0

    elif 'mipsel' == config.plugins.iptvplayer.plarform.value:
        if buffering:
            player = config.plugins.iptvplayer.defaultMIPSELMoviePlayer
            alternativePlayer = config.plugins.iptvplayer.alternativeMIPSELMoviePlayer
        else:
            player = config.plugins.iptvplayer.defaultMIPSELMoviePlayer0
            alternativePlayer = config.plugins.iptvplayer.alternativeMIPSELMoviePlayer0

    elif 'armv7' == config.plugins.iptvplayer.plarform.value:
        if buffering:
            player = config.plugins.iptvplayer.defaultARMV7MoviePlayer
            alternativePlayer = config.plugins.iptvplayer.alternativeARMV7MoviePlayer
        else:
            player = config.plugins.iptvplayer.defaultARMV7MoviePlayer0
            alternativePlayer = config.plugins.iptvplayer.alternativeARMV7MoviePlayer0

    elif 'armv5t' == config.plugins.iptvplayer.plarform.value:
        if buffering:
            player = config.plugins.iptvplayer.defaultARMV5TMoviePlayer
            alternativePlayer = config.plugins.iptvplayer.alternativeARMV5TMoviePlayer
        else:
            player = config.plugins.iptvplayer.defaultARMV5TMoviePlayer0
            alternativePlayer = config.plugins.iptvplayer.alternativeARMV5TMoviePlayer0

    elif 'i686' == config.plugins.iptvplayer.plarform.value:
        if buffering:
            player = config.plugins.iptvplayer.defaultI686MoviePlayer
            alternativePlayer = config.plugins.iptvplayer.alternativeI686MoviePlayer
        else:
            player = config.plugins.iptvplayer.defaultI686MoviePlayer0
            alternativePlayer = config.plugins.iptvplayer.alternativeI686MoviePlayer0
    else:
        player = config.plugins.iptvplayer.NaszPlayer
        alternativePlayer = config.plugins.iptvplayer.NaszPlayer

    # fix 281226: a configured player whose binary is not on the receiver (any more) was returned as it is - the
    # playback then started a missing program (exit code 127). It is replaced like 'auto' by the first one that is
    # there; the alternative never is the same player as the default one
    if player.value not in availablePlayers:
        if player.value != 'auto':
            printDBG("GetMoviePlayer player [%s] is not installed, [%s] is used" % (player.value, availablePlayers[0]))
        player = CFakeMoviePlayerOption(availablePlayers[0], GetMoviePlayerName(availablePlayers[0]))
    availablePlayers.remove(player.value)

    if alternativePlayer.value not in availablePlayers:
        if alternativePlayer.value not in ('auto', player.value):
            printDBG("GetMoviePlayer alternative player [%s] is not installed, [%s] is used" % (alternativePlayer.value, availablePlayers[0]))
        alternativePlayer = CFakeMoviePlayerOption(availablePlayers[0], GetMoviePlayerName(availablePlayers[0]))

    if useAlternativePlayer:
        return alternativePlayer

    return player
