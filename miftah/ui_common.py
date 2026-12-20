"""Shared GUI pieces: language helper, colours, style sheet, cards, drop area, bar chart, HTML helpers."""
import html
import re
import itertools
import os
import sys
from contextlib import contextmanager

from PyQt5.QtCore import QSettings, Qt, pyqtSignal
from PyQt5.QtGui import QColor, QCursor, QFont, QPainter
from PyQt5.QtWidgets import (QApplication, QFileDialog, QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton,
                             QTextBrowser, QVBoxLayout, QWidget)

from .core import FLAG_RE

NAVY, NAVY2, AMBER, AMBER2 = "#0b1f3a", "#132d52", "#f2a900", "#ffd666"
BG, CARD, LINE, INK, MUTE = "#eef1f5", "#ffffff", "#d5dbe4", "#14202e", "#5a6a7e"
OK, BAD = "#1e8449", "#b03a2e"
MONO = "Consolas" if sys.platform == "win32" else "DejaVu Sans Mono"
UI_FONT = "Segoe UI" if sys.platform == "win32" else "Noto Sans"

_lang = {"v": QSettings("MIFTAH", "MIFTAH").value("lang", "ar")}


def lang():
    return _lang["v"]


def set_lang(v):
    _lang["v"] = v
    QSettings("MIFTAH", "MIFTAH").setValue("lang", v)


def t(ar, en):
    return ar if _lang["v"] == "ar" else en


def resource(*parts):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    p = os.path.join(base, *parts)
    if not os.path.exists(p):
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), *parts)
    return p


QSS = f"""
QMainWindow, QWidget#page {{ background: {BG}; }}
QWidget {{ font-family: "{UI_FONT}"; font-size: 14px; color: {INK}; }}
QFrame#header {{ background: {NAVY}; border-bottom: 4px solid {AMBER}; }}
QFrame#header QLabel {{ color: #ffffff; }}
QLabel#logo {{ background: {AMBER}; color: {NAVY}; border-radius: 8px; font-size: 22px; font-weight: 600; }}
QLabel#appname {{ font-size: 21px; font-weight: 600; }}
QLabel#sub {{ color: {AMBER2}; font-size: 12px; }}
QLabel#dev {{ color: #dbe4f0; font-size: 12px; }}
QPushButton#langbtn {{ background: transparent; border: 2px solid {AMBER}; color: {AMBER}; border-radius: 6px;
    padding: 5px 14px; font-weight: 600; }}
QPushButton#langbtn:hover {{ background: {AMBER}; color: {NAVY}; }}
QFrame#nav {{ background: {NAVY2}; }}
QPushButton#navbtn {{ background: transparent; color: #cfd9e6; border: none; text-align: left; padding: 11px 16px;
    font-size: 15px; border-left: 4px solid transparent; border-right: 4px solid transparent; }}
QPushButton#navbtn:hover {{ background: #1b3a66; color: #ffffff; }}
QPushButton#navbtn:checked {{ background: #ffffff; color: {NAVY}; font-weight: 600; border-left: 4px solid {AMBER};
    border-right: 4px solid {AMBER}; }}
QFrame#footer {{ background: {NAVY}; }}
QFrame#footer QLabel {{ color: #b9c6d8; font-size: 12px; }}
QLabel#h2 {{ font-size: 22px; font-weight: 600; color: {NAVY}; }}
QLabel#h3 {{ font-size: 16px; font-weight: 600; color: {NAVY}; border-bottom: 2px solid {AMBER}; padding-bottom: 2px; }}
QLabel#hint {{ color: {MUTE}; font-size: 13px; }}
QFrame#card {{ background: {CARD}; border: 1px solid {LINE}; border-radius: 8px; }}
QLabel#use {{ background: #e8f6ee; border: 1px solid #9fd5b4; border-radius: 6px; padding: 8px 10px; }}
QLabel#no {{ background: #fdf0ec; border: 1px solid #e9b4a8; border-radius: 6px; padding: 8px 10px; }}
QFrame#tool {{ background: #ffffff; border: 1px solid {LINE}; border-radius: 8px; }}
QFrame#tool QLabel#ic {{ font-size: 26px; }}
QFrame#tool QLabel#tt {{ font-size: 16px; font-weight: 600; color: {NAVY}; }}
QPushButton {{ background: {NAVY}; color: #ffffff; border: none; border-radius: 5px; padding: 8px 14px; font-weight: 600; }}
QPushButton:hover {{ background: #1d3d6b; }}
QPushButton:disabled {{ background: #9aa7b8; }}
QPushButton#go {{ background: {AMBER}; color: {NAVY}; }}
QPushButton#go:hover {{ background: #ffbf1f; }}
QPushButton#lite {{ background: #e3e8ef; color: {NAVY}; }}
QPushButton#lite:hover {{ background: #d3dbe6; }}
QPushButton#sm {{ padding: 4px 9px; font-size: 12px; }}
QPlainTextEdit, QLineEdit, QTextBrowser, QSpinBox, QComboBox {{ background: #fbfcfe; border: 1px solid #b9c3d1;
    border-radius: 5px; padding: 4px; }}
QPlainTextEdit:focus, QLineEdit:focus {{ border: 2px solid {AMBER}; }}
QFrame#drop {{ border: 3px dashed #9fb0c7; border-radius: 10px; background: #f8fafc; }}
QFrame#drop[over="true"] {{ border-color: {AMBER}; background: #fff8e1; }}
QLabel#modename {{ background: {NAVY}; color: {AMBER2}; border-radius: 5px; padding: 6px 12px; font-weight: 600;
    font-family: "{MONO}"; }}
QToolBox::tab {{ background: #ffffff; border: 1px solid {LINE}; border-radius: 6px; color: {NAVY}; font-weight: 600;
    font-size: 15px; padding: 6px; }}
QToolBox::tab:selected {{ background: {NAVY}; color: #ffffff; }}
QTableWidget {{ background: #ffffff; border: 1px solid {LINE}; gridline-color: {LINE}; }}
QHeaderView::section {{ background: #eef2f7; color: {NAVY}; font-weight: 600; border: none; padding: 5px; }}
QScrollArea {{ border: none; background: transparent; }}
QCheckBox {{ spacing: 6px; }}
"""


@contextmanager
def busy():
    QApplication.setOverrideCursor(QCursor(Qt.WaitCursor))
    QApplication.processEvents()
    try:
        yield
    finally:
        QApplication.restoreOverrideCursor()


def label(text, name=None, wrap=True):
    lb = QLabel(text)
    if name:
        lb.setObjectName(name)
    lb.setWordWrap(wrap)
    lb.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return lb


def button(text, kind=None, slot=None):
    b = QPushButton(text)
    if kind:
        b.setObjectName(kind)
    b.setCursor(Qt.PointingHandCursor)
    if slot:
        b.clicked.connect(slot)
    return b


def row(*widgets, stretch=True):
    h = QHBoxLayout()
    h.setSpacing(8)
    for w in widgets:
        if isinstance(w, QWidget):
            h.addWidget(w)
        else:
            h.addLayout(w)
    if stretch:
        h.addStretch(1)
    return h


def card(title=None):
    f = QFrame()
    f.setObjectName("card")
    v = QVBoxLayout(f)
    v.setContentsMargins(14, 12, 14, 12)
    v.setSpacing(8)
    if title:
        v.addWidget(label(title, "h3", wrap=False))
    return f, v


def when_box(use, no):
    h = QHBoxLayout()
    a = label("<b>" + t("✔ استخدمه عندما:", "✔ Use it when:") + "</b><br>" + use, "use")
    b = label("<b>" + t("✘ ليس له:", "✘ Not for:") + "</b><br>" + no, "no")
    a.setTextFormat(Qt.RichText)
    b.setTextFormat(Qt.RichText)
    h.addWidget(a, 1)
    h.addWidget(b, 1)
    return h


def mono_edit(placeholder="", height=None, readonly=False):
    e = QPlainTextEdit()
    e.setPlaceholderText(placeholder)
    e.setFont(QFont(MONO, 11))
    e.setLayoutDirection(Qt.LeftToRight)
    e.setReadOnly(readonly)
    if height:
        e.setFixedHeight(height)
    return e


class DropArea(QFrame):
    fileChosen = pyqtSignal(str)

    def __init__(self, text, sub=""):
        super().__init__()
        self.setObjectName("drop")
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(86)
        v = QVBoxLayout(self)
        a = QLabel(f"<b style='font-size:17px;color:{NAVY}'>{text}</b>" + (f"<br><span style='color:{MUTE}'>{sub}</span>" if sub else ""))
        a.setAlignment(Qt.AlignCenter)
        a.setWordWrap(True)
        v.addWidget(a)

    def _set_over(self, on):
        self.setProperty("over", "true" if on else "false")
        self.style().unpolish(self)
        self.style().polish(self)

    def mousePressEvent(self, e):
        p, _ = QFileDialog.getOpenFileName(self, t("اختر ملف التحدي", "Choose the challenge file"))
        if p:
            self.fileChosen.emit(p)

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._set_over(True)

    def dragLeaveEvent(self, e):
        self._set_over(False)

    def dropEvent(self, e):
        self._set_over(False)
        urls = e.mimeData().urls()
        if urls and urls[0].toLocalFile():
            self.fileChosen.emit(urls[0].toLocalFile())


class BarChart(QWidget):
    """Simple bar chart: values with optional labels; bars above `hot` are drawn in amber."""

    def __init__(self, height=120):
        super().__init__()
        self.values, self.labels, self.vmax, self.hot = [], [], 1, None
        self.setMinimumHeight(height)
        self.setLayoutDirection(Qt.LeftToRight)

    def set_data(self, values, labels=None, vmax=None, hot=None):
        self.values, self.labels = list(values), list(labels or [])
        self.vmax = vmax or (max(values) if values else 1) or 1
        self.hot = hot
        self.update()

    def paintEvent(self, _):
        if not self.values:
            return
        p = QPainter(self)
        w, h = self.width(), self.height() - (16 if self.labels else 2)
        n = len(self.values)
        bw = w / n
        for i, v in enumerate(self.values):
            bh = max(1, v / self.vmax * (h - 4))
            color = QColor(AMBER) if self.hot is not None and v > self.hot else QColor(NAVY)
            p.fillRect(int(i * bw + 1), int(h - bh), max(1, int(bw - 2)), int(bh), color)
            if self.labels:
                p.setPen(QColor(MUTE))
                p.drawText(int(i * bw), h + 2, int(bw), 14, Qt.AlignCenter, self.labels[i])
        p.setPen(QColor("#999999"))
        p.drawLine(0, h, w, h)


# ------------------------------------------------------------------ HTML for result browsers
_ids = itertools.count()
PAYLOAD = {}


def keep(value):
    """Store a value for a link and return its key."""
    k = f"k{next(_ids)}"
    PAYLOAD[k] = value
    if len(PAYLOAD) > 5000:
        for old in list(PAYLOAD)[:2000]:
            PAYLOAD.pop(old, None)
    return k


def esc(s):
    return html.escape(str(s), quote=False)


# A custom flag format set by the user (e.g. ANU{...}); matches are highlighted in gold
# and recorded. FOUND collects every flag seen, newest last, for the writeup notebook.
USER_FLAG = {"re": None, "src": ""}
FOUND = []


def set_user_flag(pattern):
    USER_FLAG["re"] = pattern


def _record(flag):
    src = USER_FLAG.get("src", "")
    if not any(f[0] == flag for f in FOUND):
        FOUND.append((flag, src))


def mark_flags(s):
    spans = []
    for m in FLAG_RE.finditer(s):
        spans.append((m.start(), m.end(), "#c6f0d3", "#0b5d2a"))
        _record(m.group())
    uf = USER_FLAG["re"]
    if uf is not None:
        for m in uf.finditer(s):
            if not any(a <= m.start() < b for a, b, _, _ in spans):
                spans.append((m.start(), m.end(), "#ffe08a", "#7a4a00"))
                _record(m.group())
    spans.sort()
    out, last = [], 0
    for a, b, bg, fg in spans:
        if a < last:
            continue
        out.append(esc(s[last:a]))
        out.append(f"<span style='background:{bg};color:{fg};font-weight:bold'>{esc(s[a:b])}</span>")
        last = b
    out.append(esc(s[last:]))
    return "".join(out)


def code_block(text, max_len=6000):
    s = text if len(text) <= max_len else text[:max_len] + " …"
    return (f"<p dir='ltr' style='font-family:{MONO};font-size:13px;white-space:pre-wrap;background:#f6f8fb;"
            f"margin:2px 0'>{mark_flags(s)}</p>")


def result_box(title, text, use=True):
    is_flag = bool(FLAG_RE.search(text))
    k = keep(text)
    head_bg = "#dff3e6" if is_flag else "#f2f5f9"
    border = OK if is_flag else LINE
    links = f"<a href='copy:{k}'>{t('نسخ', 'Copy')}</a>"
    if use:
        links += f" &nbsp;·&nbsp; <a href='use:{k}'>{t('استخدمه كمدخل', 'Use as input')}</a>"
    badge = f"<span style='color:{OK};font-weight:bold'>FLAG ✓ </span>" if is_flag else ""
    return (f"<table width='100%' cellspacing='0' cellpadding='6' border='1' style='border-color:{border};"
            f"border-style:solid;margin-top:6px'>"
            f"<tr><td style='background:{head_bg}'>{badge}<b dir='ltr' style='font-family:{MONO};color:{NAVY}'>"
            f"{esc(title)}</b> &nbsp;&nbsp; {links}</td></tr>"
            f"<tr><td>{code_block(text)}</td></tr></table>")


def note(level, text):
    color = {"r": BAD, "g": OK, "y": "#7a5800"}.get(level, NAVY)
    sym = {"r": "!", "g": "FLAG", "y": "i"}.get(level, "•")
    return (f"<p><span style='background:{color};color:white;font-weight:bold'>&nbsp;{sym}&nbsp;</span> "
            f"{mark_flags(text)}</p>")


def _mono(v):
    return "" if re.search(r"[؀-ۿ]", str(v)) else f" style='font-family:{MONO}'"


def kv_table(rows):
    cells = "".join(f"<tr><td style='color:{MUTE};white-space:nowrap'>{esc(k)}</td>"
                    f"<td dir='ltr'{_mono(v)}>{mark_flags(str(v))}</td></tr>" for k, v in rows)
    return f"<table cellspacing='0' cellpadding='4'>{cells}</table>"


class Browser(QTextBrowser):
    """QTextBrowser whose links (copy:, use:, goto:, …) go to a handler."""

    def __init__(self, handler, min_h=80):
        super().__init__()
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.anchorClicked.connect(lambda url: handler(url.toString()))
        self.setMinimumHeight(min_h)

    def fit(self, max_h=520):
        """Grow with the content, up to max_h."""
        self.document().setTextWidth(max(200, self.viewport().width()))
        h = int(self.document().size().height()) + 12
        self.setFixedHeight(max(60, min(h, max_h)))
