# -*- coding: utf-8 -*-
#
# MiniTV (config.plugins.iptvplayer.minitv_menus): settings, host selection, INFO, favourites,
# download manager, search history and E2iPlayer info open as one big window in the zadmario style
# (image window frame and title bar) and show the running TV picture in a TV frame top right inside
# it, like the MiniTV skins' main list. All numbers here are real screen pixels of the current
# desktop (HD 1280, FHD 1920, WQHD 2560).
#
from enigma import getDesktop

from Plugins.Extensions.IPTVPlayer.tools.iptvtools import GetIconDir

# per tier: frame picture size and the TV picture inside it (x, y, w, h) = the dark opening of
# icons/<tier>/minitv_frame.png up to its white edge
_FRAME = {
    'HD': ((453, 268), (15, 10, 427, 247)),
    'FHD': ((679, 402), (22, 15, 641, 370)),
    'WQHD': ((905, 536), (30, 21, 853, 492)),
}
_SCALE = {'HD': 1.0, 'FHD': 1.5, 'WQHD': 2.0}


def _tier(screenwidth=None):
    if screenwidth is None:
        screenwidth = getDesktop(0).size().width()
    if screenwidth >= 2560:
        return 'WQHD'
    if screenwidth >= 1920:
        return 'FHD'
    return 'HD'


def scale():
    return _SCALE[_tier()]


def px(value):
    # HD reference pixels -> pixels of the current desktop
    return int(round(value * scale()))


def enabled():
    # off while "Disable live at plugin start" is on: no service runs then and the frame would
    # only show black (the settings menu says so next to the option)
    try:
        from Components.config import config
        return bool(config.plugins.iptvplayer.minitv_menus.value) and not config.plugins.iptvplayer.disable_live.value
    except Exception:
        return False


def size(withClock=True):
    # (width, height) build() takes, the clock and date under the frame included
    (w, h), _pic = _FRAME[_tier()]
    if withClock:
        h += px(76)
    return w, h


def build(x, y, withClock=True):
    # x, y: top left corner of the frame. session.VideoPicture/Pig shrinks the video into the frame
    # while the screen is open (the rest of the video plane stays black); Enigma2 gives the full
    # picture back when it closes.
    tier = _tier()
    (frameW, frameH), (picX, picY, picW, picH) = _FRAME[tier]
    parts = ["""
                <ePixmap pixmap="%s" position="%d,%d" size="%d,%d" zPosition="1" alphatest="on" />
                <widget source="session.VideoPicture" render="Pig" position="%d,%d" size="%d,%d" zPosition="3" backgroundColor="transparent" />""" % (
        GetIconDir('%s/minitv_frame.png' % tier), x, y, frameW, frameH, x + picX, y + picY, picW, picH)]
    if withClock:
        clockY = y + frameH + px(8)
        # shadowColor/shadowOffset as zad's other labels: VTi has no borderColor on labels (skin error)
        parts.append("""
                <widget source="global.CurrentTime" render="Label" position="%d,%d" size="%d,%d" foregroundColor="white" backgroundColor="black" shadowColor="black" shadowOffset="-1,-1" transparent="1" zPosition="2" font="Regular;%d" valign="center" halign="center">
                    <convert type="ClockToText">Format:%%H:%%M</convert>
                </widget>
                <widget source="global.CurrentTime" render="Label" position="%d,%d" size="%d,%d" foregroundColor="#b6b6b6" backgroundColor="black" shadowColor="black" shadowOffset="-1,-1" transparent="1" zPosition="2" font="Regular;%d" valign="center" halign="center">
                    <convert type="ClockToText">Date</convert>
                </widget>""" % (
            x, clockY, frameW, px(42), px(36),
            x, clockY + px(42), frameW, px(26), px(20)))
    return "".join(parts)


def colorKeysRow(prefix='key_'):
    # zad's classic colour key row (favourites, download manager): round icons on top, Regular;21
    # labels named <prefix>red .. <prefix>blue; fixed pixels like those windows. TV frame: top=47.
    parts = []
    for idx, color in enumerate(('red', 'green', 'yellow', 'blue')):
        x = 5 + 250 * idx
        parts.append('<ePixmap position="%d,9" zPosition="4" size="30,30" pixmap="%s" transparent="1" alphatest="on" />' % (x, GetIconDir('%s.png' % color)))
        parts.append('<widget name="%s%s" position="%d,9" size="210,27" zPosition="5" valign="center" halign="left" backgroundColor="black" font="Regular;21" transparent="1" foregroundColor="white" shadowColor="black" shadowOffset="-1,-1" />' % (prefix, color, x + 40))
    return '\n         '.join(parts)


def maxWindowSize():
    # zad's big windows (favourites, download manager): desktop - 190 x 195
    desktop = getDesktop(0).size()
    return desktop.width() - 190, desktop.height() - 195


def sideWidth(withClock=True):
    # width the TV frame column takes on the right of a window (gap + frame + margin)
    return px(15) + size(withClock)[0] + px(10)


def layout(withClock=True, top=None, width=None, height=None):
    # a window in the zadmario style - the image skin's window frame and title bar stay - with the
    # TV frame top right inside it; size of zad's big windows unless width/height are given (the host
    # selection fits its window to its grid). Dict with the window size, the TV frame's place, the
    # right edge the window's own lists/texts keep to ('contentRight') and the frame XML ('xml');
    # None with MiniTV off. top: y of the TV frame in the window (under a row of colour keys).
    if not enabled():
        return None
    maxW, maxH = maxWindowSize()
    width, height = width or maxW, height or maxH
    frameW = size(withClock)[0]
    frameX, frameY = width - frameW - px(10), px(10) if top is None else top
    return {'position': 'center,center', 'width': width, 'height': height, 'frameX': frameX, 'frameY': frameY,
            'contentRight': frameX - px(15), 'xml': build(frameX, frameY, withClock)}
