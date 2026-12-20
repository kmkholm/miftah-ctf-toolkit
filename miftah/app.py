"""MIFTAH main window and pages (PyQt5)."""
import base64
import datetime
import json
import os
import re
import sys

import numpy as np
from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtGui import QFont, QIcon, QImage, QKeySequence, QPixmap
from PyQt5.QtWidgets import (QApplication, QButtonGroup, QCheckBox, QComboBox, QFileDialog, QFrame, QGridLayout,
                             QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPushButton,
                             QScrollArea, QShortcut, QSpinBox, QStackedWidget, QTableWidget, QTableWidgetItem,
                             QToolBox, QVBoxLayout, QWidget)

from . import (AFFILIATION, AFFILIATION_AR, APP_NAME, APP_NAME_AR, AUTHOR, AUTHOR_AR, EMAIL, ORCID, __version__)
from . import core as C
from . import forensics as F
from .content import CATS, CMDS, GUIDE, OP_HINTS, TEAM_RULES, TOOL_CARDS
from .ui_common import (AMBER, MONO, MUTE, NAVY, PAYLOAD, QSS, BarChart, Browser, DropArea, busy, button, card,
                        code_block, esc, keep, kv_table, label, lang, mark_flags, mono_edit, note, resource,
                        result_box, row, set_lang, t, when_box)

TABS = [("home", "★", ("ابدأ هنا", "Start here")), ("decode", "1", ("كاشف التشفير", "Cipher detector")),
        ("image", "2", ("محلّل الصور", "Image analyzer")), ("file", "3", ("محلّل الملفات", "File analyzer")),
        ("rsa", "4", ("RSA والرياضيات", "RSA & math")), ("convert", "5", ("محوّلات و JWT", "Converters & JWT")),
        ("guide", "?", ("دليل الحل", "Solving guide")), ("cmds", "$", ("أوامر Kali", "Kali commands")),
        ("about", "i", ("عن الأداة", "About"))]


def save_bytes(parent, name, data):
    p, _ = QFileDialog.getSaveFileName(parent, t("حفظ", "Save"), name)
    if p:
        with open(p, "wb") as f:
            f.write(data)
        parent.win.toast(t("تم الحفظ ✓ ", "Saved ✓ ") + os.path.basename(p))


class Page(QWidget):
    """Scrollable page with a vertical layout `self.v`."""

    def __init__(self, win, title):
        super().__init__()
        self.win = win
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("page")
        self.v = QVBoxLayout(inner)
        self.v.setContentsMargins(22, 16, 22, 30)
        self.v.setSpacing(12)
        self.v.addWidget(label(title, "h2"))
        sc.setWidget(inner)
        outer.addWidget(sc)
        self.scroll = sc

    def end(self):
        self.v.addStretch(1)

    def link(self, url):
        self.win.on_link(url)


# =================================================================== HOME
class HomePage(Page):
    def __init__(self, win):
        super().__init__(win, t("ابدأ هنا: ماذا لديك؟", "Start here: what do you have?"))
        f, v = card()
        drop = DropArea(t("اسحب ملف التحدي هنا أو اضغط لاختياره", "Drop the challenge file here, or click to choose it"),
                        t("صورة، ملف مجهول، zip، pcap ... تذهب الأداة به إلى المكان الصحيح",
                          "image, unknown file, zip, pcap … the tool sends it to the right place"))
        drop.fileChosen.connect(win.route_file)
        v.addWidget(drop)
        v.addWidget(label(t("أو الصق النص الغريب الذي أعطاك إياه التحدي:", "…or paste the strange text the challenge gave you:"), "hint"))
        self.text = mono_edit("ZmxhZ3t0cnlfbWV9   /   .-.. --- .-..   /   5d41402abc4b2a76b9719d911017c592", 90)
        v.addWidget(self.text)
        v.addLayout(row(button(t("⚡ حلّل وخذني للأداة المناسبة", "⚡ Analyze and take me to the right tool"), "go", self.analyze)))
        self.out = Browser(self.link, 0)
        self.out.hide()
        v.addWidget(self.out)
        self.v.addWidget(f)

        self.v.addWidget(label(t("أي أداة أستخدم ومتى؟", "Which tool, and when?"), "h3", wrap=False), 0, Qt.AlignLeading)
        grid = QGridLayout()
        grid.setSpacing(12)
        for i, (ic, tab, name, desc) in enumerate(TOOL_CARDS):
            tf = QFrame()
            tf.setObjectName("tool")
            tv = QVBoxLayout(tf)
            a = QLabel(str(i + 1) if i < 5 else "?")
            a.setFixedSize(34, 34)
            a.setAlignment(Qt.AlignCenter)
            a.setStyleSheet(f"background:{AMBER};color:{NAVY};border-radius:17px;font-size:16px;font-weight:600")
            tv.addWidget(a)
            tv.addWidget(label(t(*name), "tt"))
            tv.addWidget(label(t(*desc), "hint"))
            tv.addStretch(1)
            tv.addLayout(row(button(t("افتح", "Open"), "sm", lambda _, x=tab: win.show_tab(x))))
            grid.addWidget(tf, i // 3, i % 3)
        self.v.addLayout(grid)

        self.v.addWidget(label(t("خمس قواعد للفريق", "Five team rules"), "h3", wrap=False), 0, Qt.AlignLeading)
        f2, v2 = card()
        v2.addWidget(label("<br>".join(f"<b style='color:{NAVY}'>{i + 1}.</b> {t(*r)}" for i, r in enumerate(TEAM_RULES))))
        self.v.addWidget(f2)
        self.end()

    def analyze(self):
        s = self.text.toPlainText().strip()
        if not s:
            self.win.toast(t("الصق نصاً أو اسحب ملفاً", "Paste text or drop a file"))
            return
        ids = C.identify(s)
        big = bool(re.search(r"^\s*(n|e|c)\s*[=:]", s, re.M | re.I)) or any("Big number" in i[0] for i in ids)
        jwt = any(i[0] == "JWT" for i in ids)
        target = "rsa" if big else "convert" if jwt else "decode"
        names = {"rsa": t("RSA والرياضيات", "RSA & math"), "convert": t("محوّلات و JWT", "Converters & JWT"),
                 "decode": t("كاشف التشفير", "Cipher detector")}
        h = "".join(f"<p>• <b>{esc(n)}</b> — {esc(w)}</p>" for n, w, _ in ids[:4])
        h += f"<p><a href='goto:{target}'><b>{t('اذهب إلى', 'Go to')}: {names[target]} {t('←', '→')}</b></a></p>"
        self.out.setHtml(h)
        self.out.show()
        self.out.fit(260)
        p = self.win.pages
        if target == "decode":
            p["decode"].inp.setPlainText(s)
        elif target == "convert":
            p["convert"].jwt.setPlainText(s)
        else:
            p["rsa"].fill_from_text(s)


# =================================================================== DECODER
OPS = [
    ("From Base64", lambda s, k, b: C._t(C.from_base64(s))), ("To Base64", lambda s, k, b: base64.b64encode(b).decode()),
    ("From Base32", lambda s, k, b: C._t(C.from_base32(s))), ("To Base32", lambda s, k, b: base64.b32encode(b).decode()),
    ("From Hex", lambda s, k, b: C._t(C.hex_to_bytes(s))), ("To Hex", lambda s, k, b: b.hex(" ")),
    ("From Binary", lambda s, k, b: C._t(C.from_binary(s))), ("To Binary", lambda s, k, b: " ".join(f"{x:08b}" for x in b)),
    ("From Decimal", lambda s, k, b: C._t(C.from_decimal(s))), ("To Decimal", lambda s, k, b: " ".join(map(str, b))),
    ("From Octal", lambda s, k, b: C._t(C.from_octal(s))), ("From Base58", lambda s, k, b: C._t(C.from_base58(s))),
    ("From Base85", lambda s, k, b: C._t(C.from_base85(s if "<~" in s else "<~" + s + "~>"))),
    ("URL decode", lambda s, k, b: C.from_url(s) or s), ("URL encode", lambda s, k, b: C.urllib.parse.quote(s)),
    ("HTML entities decode", lambda s, k, b: C.from_html(s) or s), ("Unescape \\x \\u", lambda s, k, b: C.from_escapes(s) or s),
    ("Morse decode", lambda s, k, b: C.from_morse(s)), ("Morse encode", lambda s, k, b: C.to_morse(s)),
    ("ROT13", lambda s, k, b: C.caesar(s, 13)), ("ROT47", lambda s, k, b: C.rot47(s)),
    ("Caesar (key = shift)", lambda s, k, b: C.caesar(s, -int(k or 3))),
    ("All Caesar shifts", lambda s, k, b: "\n".join(f"+{i:2d}  {C.caesar(s, i)}" for i in range(1, 26))),
    ("Atbash", lambda s, k, b: C.atbash(s)), ("Reverse", lambda s, k, b: s[::-1]),
    ("Affine brute force", lambda s, k, b: "\n".join(f"a={a} b={bb}   {o}" for a, bb, o in C.affine_brute(s))),
    ("Vigenère decrypt (key)", lambda s, k, b: C.vigenere(s, k or "key", True)),
    ("Vigenère encrypt (key)", lambda s, k, b: C.vigenere(s, k or "key", False)),
    ("Rail fence decrypt (key = rails)", lambda s, k, b: C.rail_fence_decrypt(s, int(k or 3))),
    ("All rail fences 2–10", lambda s, k, b: "\n".join(f"{r}: {C.rail_fence_decrypt(s, r)}" for r in range(2, 11))),
    ("Bacon decode", lambda s, k, b: C.bacon_decode(s)), ("Brainfuck run", lambda s, k, b: C.run_brainfuck(s)),
    ("Ook! run", lambda s, k, b: C.run_brainfuck(C.ook_to_bf(s) or "")), ("Braille decode", lambda s, k, b: C.from_braille(s)),
    ("XOR with key (text or 0x-hex)", lambda s, k, b: C.xor_bytes(b, _key_bytes(k)).decode("latin-1")),
    ("XOR brute force (1 byte)", lambda s, k, b: "\n".join(f"key 0x{kk:02x}  {C.safe_text(o.encode('latin-1'))}" for kk, o in C.xor_brute(b))),
    ("XOR key from known start (key = flag{)", lambda s, k, b: _known_xor(b, k)),
    ("Text → hash identify", lambda s, k, b: "\n".join(f"{n}   {h}" for n, h in C.identify_hash(s)) or "not a known hash format"),
]


def _key_bytes(k):
    k = (k or "").strip()
    return bytes.fromhex(k[2:]) if re.fullmatch(r"0x[0-9a-fA-F]+", k) and len(k) % 2 == 0 else (k or "\0").encode()


def _known_xor(b, k):
    key = C.xor_known_prefix(b, k or "flag{")
    return f"key bytes: {key.hex(' ')}\nkey text : {key.decode('latin-1')}\n" + t(
        "إذا تكرر المفتاح فاستخدم الجزء المتكرر مع «XOR with key»", "If the key repeats, use the repeating part with “XOR with key”")


class DecodePage(Page):
    def __init__(self, win):
        super().__init__(win, t("1 · كاشف التشفير والترميز", "1 · Cipher & encoding detector"))
        self.v.addLayout(when_box(
            t("يعطيك التحدي نصاً غريباً: رموز، أرقام، نقاط وشُرَط، حروف مخلوطة، هاش، أو Base64.",
              "the challenge gives you strange text: symbols, numbers, dots and dashes, scrambled letters, a hash or Base64."),
            t("الملفات والصور (اذهب لـ 2 و 3)، وأرقام RSA الكبيرة (اذهب لـ 4).",
              "files and images (go to 2 and 3), or big RSA numbers (go to 4).")))
        f, v = card()
        self.inp = mono_edit("paste ciphertext / encoded text here", 110)
        v.addWidget(self.inp)
        v.addLayout(row(button(t("⚡ فك تلقائي (جرّب كل شيء)", "⚡ Auto-decode (try everything)"), "go", self.auto),
                        button(t("ما نوع هذا النص؟", "What is this text?"), None, self.ident),
                        button(t("تحليل التكرار", "Frequency analysis"), "lite", self.freq),
                        button(t("حل Vigenère تلقائياً", "Auto-solve Vigenère"), "lite", self.vig)))
        v.addWidget(label(t("الترتيب المقترح: «فك تلقائي» أولاً. إن لم يظهر العلم اضغط «ما نوع هذا النص؟» ثم اتبع اقتراحه.",
                            "Suggested order: Auto-decode first. If no flag appears, press “What is this text?” and follow its suggestion."), "hint"))
        self.chart = BarChart(130)
        self.chart.hide()
        v.addWidget(self.chart)
        self.out = Browser(self.link, 0)
        self.out.hide()
        v.addWidget(self.out)
        self.v.addWidget(f)

        f2, v2 = card(t("عمليات يدوية (خطوة خطوة)", "Manual operations (step by step)"))
        self.op = QComboBox()
        self.op.addItems([o[0] for o in OPS])
        self.op.currentIndexChanged.connect(self.op_hint)
        self.key = QLineEdit()
        self.key.setPlaceholderText("key / shift / rails")
        self.key.setLayoutDirection(Qt.LeftToRight)
        self.key.setFixedWidth(200)
        self.hexin = QCheckBox(t("المدخل hex", "input is hex"))
        v2.addLayout(row(self.op, self.key, self.hexin, button(t("نفّذ", "Run"), None, self.run_op)))
        self.hint = label("", "hint")
        v2.addWidget(self.hint)
        self.opout = mono_edit("", 130, True)
        v2.addWidget(self.opout)
        v2.addLayout(row(button(t("⤴ استخدم الناتج كمدخل جديد", "⤴ Use output as new input"), "lite", self.chain),
                         button(t("نسخ", "Copy"), "lite", lambda: self.win.copy(self.opout.toPlainText()))))
        self.v.addWidget(f2)
        self.end()

    def show_html(self, h, chart=False):
        self.chart.setVisible(chart)
        self.out.setHtml(h)
        self.out.show()
        self.out.fit(700)

    def auto(self):
        s = self.inp.toPlainText().strip()
        if not s:
            return
        with busy():
            res = C.auto_decode(s)
        flagged = [r for r in res if C.FLAG_RE.search(r[2])]
        h = ""
        if C.FLAG_RE.search(s):
            h += note("g", t("النص نفسه يحتوي العلم!", "The input itself contains the flag!"))
        if not res:
            h += f"<p>{t('لم تنجح أي عملية فك. اضغط «ما نوع هذا النص؟» أو جرّب XOR و Vigenère من العمليات اليدوية.', 'No decoding worked. Press “What is this text?” or try XOR / Vigenère in manual operations.')}</p>"
        else:
            h += f"<p style='color:{MUTE}'>" + (t("✓ وُجد العلم. السلسلة (→) تبيّن ترتيب الفك.", "✓ Flag found. The chain (→) shows the decoding order.") if flagged else
                                                t("أفضل النتائج مرتبة من الأكثر قابلية للقراءة. السلسلة (→) تبيّن ترتيب الفك.", "Best results, most readable first. The chain (→) shows the decoding order.")) + "</p>"
            ordered = flagged + [r for r in res if r not in flagged]
            h += "".join(result_box(" → ".join(p), txt) for _, p, txt in ordered[:10])
        self.show_html(h)

    def ident(self):
        s = self.inp.toPlainText().strip()
        if not s:
            return
        ids = C.identify(s)
        h = f"<table width='100%' cellspacing='0' cellpadding='6' border='1' style='border-color:#d5dbe4;border-style:solid'>"
        h += f"<tr style='background:#eef2f7'><th>{t('الاحتمال', 'Guess')}</th><th>{t('السبب / ماذا تفعل', 'Why / what to do')}</th><th>%</th></tr>"
        h += "".join(f"<tr><td><b>{esc(n)}</b></td><td>{esc(w)}</td><td>{c}</td></tr>" for n, w, c in ids) + "</table>"
        h += f"<p style='color:{MUTE}'>{t('طول النص', 'Length')}: {len(s)} · {t('أحرف مختلفة', 'distinct chars')}: {len(set(s))}</p>"
        names = [i[0] for i in ids]
        if any(n.startswith("Hash") for n in names):
            h += f"<p>{t('الهاش لا يُفك بل يُخمَّن: جرّب crackstation.net ثم hashcat أو john على Kali (انظر «أوامر Kali»).', 'A hash is guessed, not decoded: try crackstation.net, then hashcat or john on Kali (see “Kali commands”).')}</p>"
        if "Brainfuck" in names:
            h += result_box("Brainfuck → run", C.run_brainfuck(s) or "")
        if "Ook!" in names:
            h += result_box("Ook! → run", C.run_brainfuck(C.ook_to_bf(s) or "") or "")
        if "Braille" in names:
            h += result_box("Braille", C.from_braille(s))
        if "JWT" in names:
            self.win.pages["convert"].jwt.setPlainText(s)
            h += f"<p><a href='goto:convert'><b>{t('افتح فك JWT ←', 'Open the JWT decoder →')}</b></a></p>"
        self.show_html(h)

    def freq(self):
        s = self.inp.toPlainText()
        cnt = C.letter_counts(s)
        n = sum(cnt)
        if n < 10:
            self.show_html(f"<p>{t('النص قصير أو لا يحتوي حروفاً إنجليزية.', 'Too short or no English letters.')}</p>")
            return
        self.chart.set_data([c / n * 100 for c in cnt], [chr(65 + i) for i in range(26)], max(13, max(cnt) / n * 100))
        ioc = C.index_of_coincidence(s)
        top = " ".join(chr(65 + i) for i in sorted(range(26), key=lambda i: -cnt[i])[:6])
        h = kv_table([(t("عدد الحروف", "Letters"), n), ("IoC", f"{ioc:.4f}   (English ≈ 0.066 · random ≈ 0.038)"),
                      (t("الأكثر تكراراً", "Most frequent"), f"{top}   (English: E T A O I N)")])
        h += "<p>" + (t("IoC مرتفع: شفرة إبدال أحادي (Caesar أو Atbash أو Affine أو إبدال بكلمة مفتاح) أو تبديل مواقع. جرّب «All Caesar shifts» و Affine، وإن فشلت استخدم quipqiup.com.",
                        "High IoC: mono-alphabetic (Caesar, Atbash, Affine, keyword) or transposition. Try “All Caesar shifts” and Affine; otherwise quipqiup.com.")
                      if ioc > 0.058 else t("IoC منخفض: غالباً Vigenère. اضغط «حل Vigenère تلقائياً».", "Low IoC: probably Vigenère. Press “Auto-solve Vigenère”.")) + "</p>"
        self.show_html(h, chart=True)

    def vig(self):
        s = self.inp.toPlainText()
        if len(re.sub(r"[^a-zA-Z]", "", s)) < 20:
            self.show_html(f"<p>{t('يحتاج نصاً أطول (20 حرفاً على الأقل).', 'Needs a longer text (20+ letters).')}</p>")
            return
        with busy():
            c = C.auto_vigenere(s)
        h = f"<p style='color:{MUTE}'>{t('المفاتيح المرشحة. إذا كان الناتج شبه مقروء فعدّل حرفاً في المفتاح يدوياً من «العمليات اليدوية ← Vigenère decrypt».', 'Candidate keys. If the result is almost readable, fix one key letter in “Manual operations → Vigenère decrypt”.')}</p>"
        h += "".join(result_box(f"key = {k}  ({len(k)})", p) for k, p in c)
        self.show_html(h)

    def op_hint(self):
        hnt = OP_HINTS.get(OPS[self.op.currentIndex()][0])
        self.hint.setText(t(*hnt) if hnt else "")

    def run_op(self):
        s, k = self.inp.toPlainText(), self.key.text()
        if self.hexin.isChecked():
            b = C.hex_to_bytes(s) or b""
        else:
            b = C.s2b(s)
        try:
            with busy():
                out = OPS[self.op.currentIndex()][1](s, k, b)
        except Exception as e:
            out = f"Error: {e}"
        self.opout.setPlainText(out if out is not None else t("✘ لا ينطبق على هذا المدخل", "✘ does not apply to this input"))

    def chain(self):
        self.inp.setPlainText(self.opout.toPlainText())
        self.hexin.setChecked(False)
        self.win.toast(t("وُضع في المدخل", "Placed in input"))


# =================================================================== IMAGE
class ImagePage(Page):
    def __init__(self, win):
        super().__init__(win, t("2 · محلّل الصور (Steganography)", "2 · Image analyzer (steganography)"))
        self.v.addLayout(when_box(
            t("التحدي صورة PNG أو JPG أو BMP أو GIF، والعلم «مخفي داخل الصورة».",
              "the challenge is a PNG, JPG, BMP or GIF image and the flag is “hidden inside”."),
            t("الصور المحمية بكلمة سر عبر steghide: هذه على Kali (stegseek). وقراءة QR: استخدم zbarimg.",
              "images hidden with steghide and a password: use stegseek on Kali. QR codes: use zbarimg.")))
        drop = DropArea(t("اسحب الصورة هنا أو اضغط", "Drop the image here or click"))
        drop.fileChosen.connect(self.load_path)
        self.v.addWidget(drop)
        self.bytes, self.name, self.rgba, self.alpha = None, "", None, False
        self.modes, self.mi, self.scan_res, self.rep = [], 0, [], None

        self.work = QWidget()
        wv = QVBoxLayout(self.work)
        wv.setContentsMargins(0, 0, 0, 0)
        wv.setSpacing(12)
        f1, v1 = card(t("الخطوة 1 · البيانات الوصفية والبنية", "Step 1 · Metadata and structure"))
        v1.addWidget(label(t("أسرع مكان للعلم: التعليقات، EXIF، نصوص PNG، وبيانات بعد نهاية الصورة.",
                             "Quickest places for a flag: comments, EXIF, PNG text chunks and data after the end of the image."), "hint"))
        self.meta = Browser(self.link)
        v1.addWidget(self.meta)
        self.b_fix = button(t("احفظ الصورة بالأبعاد الصحيحة", "Save with the real size"), "go", self.save_fixed)
        self.b_trail = button(t("احفظ البيانات الزائدة", "Save the extra data"), None, self.save_trail)
        self.b_trail_open = button(t("افتحها في محلّل الملفات", "Open it in the file analyzer"), "go", self.open_trail)
        v1.addLayout(row(self.b_fix, self.b_trail, self.b_trail_open))
        wv.addWidget(f1)

        f2, v2 = card(t("الخطوة 2 · طبقات الألوان والبتات (مثل StegSolve)", "Step 2 · Colour and bit planes (like StegSolve)"))
        v2.addWidget(label(t("اضغط ◀ ▶ أو أسهم لوحة المفاتيح، وابحث عن كتابة أو شكل يظهر في إحدى الطبقات، خصوصاً bit 0.",
                             "Press ◀ ▶ (or the arrow keys) and look for text or shapes in a plane, especially bit 0."), "hint"))
        self.mname = QLabel("Original")
        self.mname.setObjectName("modename")
        self.msel = QComboBox()
        self.msel.currentIndexChanged.connect(self.pick_mode)
        self.zoom = QCheckBox(t("تكبير ×3", "zoom ×3"))
        self.zoom.toggled.connect(self.render)
        v2.addLayout(row(button("◀", None, lambda: self.step(-1)), self.mname, button("▶", None, lambda: self.step(1)),
                         self.msel, self.zoom, button(t("احفظ هذه الصورة", "Save this view"), "lite", self.save_view)))
        self.view = QLabel()
        self.view.setAlignment(Qt.AlignCenter)
        self.view.setStyleSheet("background:#e5e5e5;border:1px solid #d5dbe4")
        sc = QScrollArea()
        sc.setWidget(self.view)
        sc.setWidgetResizable(True)
        sc.setMinimumHeight(380)
        v2.addWidget(sc)
        wv.addWidget(f2)
        for key, d in ((Qt.Key_Right, 1), (Qt.Key_Left, -1)):
            sh = QShortcut(QKeySequence(key), self)
            sh.setContext(Qt.WidgetWithChildrenShortcut)
            sh.activated.connect(lambda d=d: self.step(d if lang() == "en" else -d))

        f3, v3 = card(t("الخطوة 3 · استخراج LSB (مثل zsteg)", "Step 3 · LSB extraction (like zsteg)"))
        v3.addLayout(row(button(t("⚡ فحص تلقائي لكل التركيبات الشائعة", "⚡ Auto-scan all common combinations"), "go", self.lsb_scan)))
        self.scan_out = Browser(self.link, 0)
        self.scan_out.hide()
        v3.addWidget(self.scan_out)
        v3.addWidget(label(t("استخراج يدوي بإعدادات محددة:", "Manual extraction with chosen settings:"), "hint"))
        self.chk = [QCheckBox(c) for c in "RGBA"]
        for c in self.chk[:3]:
            c.setChecked(True)
        self.corder = QComboBox()
        self.corder.addItems(["R→G→B", "B→G→R"])
        v3.addLayout(row(QLabel(t("القنوات:", "Channels:")), *self.chk, self.corder))
        self.bits = [QCheckBox(str(i)) for i in range(8)]
        self.bits[0].setChecked(True)
        v3.addLayout(row(QLabel(t("البتات:", "Bits:")), *self.bits))
        self.sorder = QComboBox()
        self.sorder.addItems(["xy (rows)", "yx (columns)"])
        self.pack = QComboBox()
        self.pack.addItems(["MSB-first", "LSB-first"])
        v3.addLayout(row(self.sorder, self.pack, button(t("استخرج", "Extract"), None, self.lsb_manual),
                         button(t("احفظ الناتج .bin", "Save .bin"), "lite", self.lsb_save)))
        self.lsb_out = mono_edit("", 200, True)
        v3.addWidget(self.lsb_out)
        wv.addWidget(f3)
        self.work.hide()
        self.v.addWidget(self.work)
        self.end()

    def load_path(self, p):
        with open(p, "rb") as f:
            self.load_bytes(f.read(), os.path.basename(p))

    def load_bytes(self, data, name):
        self.bytes, self.name = data, name
        self.win.state["image"] = (data, name)
        with busy():
            img = QImage.fromData(data)
            if not img.isNull():
                img = img.convertToFormat(QImage.Format_RGBA8888)
                w, h = img.width(), img.height()
                ptr = img.constBits()
                ptr.setsize(img.byteCount())
                self.rgba = np.frombuffer(ptr, np.uint8).reshape(h, img.bytesPerLine())[:, :w * 4].reshape(h, w, 4).copy()
                self.alpha = bool((self.rgba[..., 3] != 255).any())
            else:
                self.rgba = None
            self.rep = F.image_report(data, name)
        self.modes = F.bit_plane_modes(self.alpha)
        self.msel.blockSignals(True)
        self.msel.clear()
        self.msel.addItems([m[0] for m in self.modes])
        self.msel.blockSignals(False)
        self.mi = 0
        self.show_meta()
        self.render()
        self.scan_out.hide()
        self.lsb_out.clear()
        self.work.show()
        self.win.pages["file"].load_bytes(data, name, quiet=True)

    def show_meta(self):
        r = self.rep
        items = list(r["items"])
        if self.rgba is not None:
            items.insert(2, (t("الأبعاد", "Dimensions"), f"{self.rgba.shape[1]} × {self.rgba.shape[0]}" + (" (alpha)" if self.alpha else "")))
        h = "".join(note(lv, t(ar, en)) for lv, en, ar in r["notes"])
        if not r["notes"]:
            h = f"<p style='color:{MUTE}'>{t('لا شيء مريب في البنية. انتقل للخطوة 2.', 'Nothing suspicious in the structure. Go to Step 2.')}</p>"
        h += kv_table(items)
        self.meta.setHtml(h)
        self.meta.fit(420)
        self.b_fix.setVisible(bool(r["png_fix"]))
        self.b_trail.setVisible(r["trail"] is not None)
        self.b_trail_open.setVisible(r["trail"] is not None)

    def step(self, d):
        if self.modes:
            self.mi = (self.mi + d) % len(self.modes)
            self.render()

    def pick_mode(self, i):
        if 0 <= i < len(self.modes):
            self.mi = i
            self.render()

    def current_view(self):
        _, kind, a, b = self.modes[self.mi]
        return F.render_mode(self.rgba, kind, a, b)

    def render(self):
        if self.rgba is None:
            self.view.setText(t("لا يمكن عرض الصورة (تالفة؟) — جرّب الإصلاح في الخطوة 1 أو في محلّل الملفات",
                                "Cannot draw the image (corrupt?) — try the repair in Step 1 or in the file analyzer"))
            return
        self.mname.setText(f"{self.modes[self.mi][0]}  ({self.mi + 1}/{len(self.modes)})")
        self.msel.blockSignals(True)
        self.msel.setCurrentIndex(self.mi)
        self.msel.blockSignals(False)
        arr = np.ascontiguousarray(self.current_view())
        h, w = arr.shape[:2]
        img = QImage(arr.data, w, h, w * 4, QImage.Format_RGBA8888).copy()
        pm = QPixmap.fromImage(img)
        if self.zoom.isChecked():
            pm = pm.scaled(w * 3, h * 3, Qt.KeepAspectRatio, Qt.FastTransformation)
        self.view.setPixmap(pm)

    def save_view(self):
        if self.rgba is None:
            return
        p, _ = QFileDialog.getSaveFileName(self, t("حفظ", "Save"), self.modes[self.mi][0].replace(" ", "_") + ".png", "PNG (*.png)")
        if p:
            arr = np.ascontiguousarray(self.current_view())
            h, w = arr.shape[:2]
            QImage(arr.data, w, h, w * 4, QImage.Format_RGBA8888).copy().save(p)
            self.win.toast(t("تم الحفظ ✓", "Saved ✓"))

    def save_fixed(self):
        save_bytes(self, "fixed_" + self.name, F.png_with_size(self.bytes, self.rep["png_fix"]))

    def save_trail(self):
        save_bytes(self, "extra_data." + F.detect_type(self.rep["trail"])[1].replace("?", "bin"), self.rep["trail"])

    def open_trail(self):
        tr = self.rep["trail"]
        self.win.show_tab("file")
        self.win.pages["file"].load_bytes(tr, "extra_data." + F.detect_type(tr)[1].replace("?", "bin"))

    def lsb_scan(self):
        if self.rgba is None:
            return
        with busy():
            self.scan_res = F.lsb_scan(self.rgba, self.alpha)
        if not self.scan_res:
            h = f"<p>{t('لا يوجد نص أو ملف واضح في LSB. افحص طبقات البتات بالعين، أو stegseek إذا كانت JPG.', 'No clear text or file in the LSBs. Check bit planes by eye, or stegseek if it is a JPG.')}</p>"
        else:
            h = ""
            for i, r in enumerate(self.scan_res[:12]):
                badge = "<span style='color:#1e8449;font-weight:bold'>FLAG ✓ </span>" if r["flag"] else (f"<span style='color:#7a5800;font-weight:bold'>{esc(r['type'])} </span>" if r["type"] else "")
                h += (f"<table width='100%' cellspacing='0' cellpadding='6' border='1' style='border-color:{'#1e8449' if r['flag'] else '#d5dbe4'};border-style:solid;margin-top:6px'>"
                      f"<tr><td style='background:{'#dff3e6' if r['flag'] else '#f2f5f9'}'>{badge}<b style='font-family:{MONO}'>{esc(r['cfg'])}</b>"
                      f" &nbsp; <a href='lsb:{i}'>{t('استخرج كاملاً واحفظ', 'Extract fully and save')}</a></td></tr>"
                      f"<tr><td>{code_block(r['text'])}</td></tr></table>")
        self.scan_out.setHtml(h)
        self.scan_out.show()
        self.scan_out.fit(600)

    def lsb_full(self, i):
        r = self.scan_res[i]
        with busy():
            data = F.lsb_extract(self.rgba, r["ch"], r["bits"], r["order"], r["pack"], 4_000_000)
        ext = F.detect_type(data)[1]
        save_bytes(self, "lsb_" + re.sub(r"[^a-z0-9]+", "_", r["cfg"]) + "." + ("bin" if ext in ("?", "txt") else ext), data)

    def _manual_settings(self):
        ch = [i for i, c in enumerate(self.chk) if c.isChecked()]
        if self.corder.currentIndex() == 1:
            ch = [c for c in (2, 1, 0) if c in ch] + ([3] if 3 in ch else [])
        bits = [i for i, c in enumerate(self.bits) if c.isChecked()]
        return ch, bits, "row" if self.sorder.currentIndex() == 0 else "col", "msb" if self.pack.currentIndex() == 0 else "lsb"

    def lsb_manual(self):
        if self.rgba is None:
            return
        ch, bits, order, pack = self._manual_settings()
        if not ch or not bits:
            return
        with busy():
            self.lsb_data = F.lsb_extract(self.rgba, ch, bits, order, pack, 400_000)
        d = self.lsb_data
        hexd = "\n".join(f"{i * 16:08x}  {d[i * 16:i * 16 + 16].hex(' ')}" for i in range(8))
        self.lsb_out.setPlainText(f"{t('النوع', 'Type')}: {F.detect_type(d)[0]}\n\n{C.safe_text(d[:3000])}\n\n— hex —\n{hexd}")

    def lsb_save(self):
        if getattr(self, "lsb_data", None):
            save_bytes(self, "lsb_extract.bin", self.lsb_data)


# =================================================================== FILE
class FilePage(Page):
    def __init__(self, win):
        super().__init__(win, t("3 · محلّل الملفات (Forensics)", "3 · File analyzer (forensics)"))
        self.v.addLayout(when_box(
            t("عندك ملف لا تعرف نوعه، ملف لا يفتح (تالف)، ملف بداخله ملفات، أو zip، أو تريد strings و hex.",
              "you have a file of unknown type, a file that will not open, files inside a file, a zip, or you need strings and hex."),
            t("تحليل pcap بالتفصيل (Wireshark)، تفريغ الذاكرة (Volatility)، وفك البرامج (Ghidra). هنا تأخذ أول نظرة فقط.",
              "deep pcap analysis (Wireshark), memory dumps (Volatility) or decompiling (Ghidra). Here you get the first look.")))
        drop = DropArea(t("اسحب أي ملف هنا أو اضغط", "Drop any file here or click"))
        drop.fileChosen.connect(self.load_path)
        self.v.addWidget(drop)
        self.data, self.name, self.off, self.emb, self.zip = None, "", 0, [], None
        self.work = QWidget()
        wv = QVBoxLayout(self.work)
        wv.setContentsMargins(0, 0, 0, 0)
        wv.setSpacing(12)

        f, v = card(t("ملخص الملف", "File summary"))
        self.sum = Browser(self.link)
        v.addWidget(self.sum)
        v.addWidget(label(t("الإنتروبيا على طول الملف (المرتفع = مضغوط أو مشفّر أو ملف مدفون):",
                            "Entropy along the file (high = compressed, encrypted or a buried file):"), "hint"))
        self.ent = BarChart(70)
        v.addWidget(self.ent)
        wv.addWidget(f)
        f, v = card(t("بحث عن العلم داخل الملف", "Flag search inside the file"))
        self.flag = Browser(self.link)
        v.addWidget(self.flag)
        wv.addWidget(f)
        f, v = card(t("ملفات مدفونة داخل الملف (مثل binwalk)", "Files buried inside (like binwalk)"))
        self.embb = Browser(self.link)
        v.addWidget(self.embb)
        wv.addWidget(f)
        self.zcard, v = card(t("محتوى ZIP", "ZIP contents"))
        self.zipb = Browser(self.link)
        v.addWidget(self.zipb)
        wv.addWidget(self.zcard)
        f, v = card("Strings")
        self.smin = QSpinBox()
        self.smin.setRange(3, 50)
        self.smin.setValue(6)
        self.sfilter = QLineEdit()
        self.sfilter.setPlaceholderText("filter… (flag, pass, http)")
        self.sfilter.returnPressed.connect(self.show_strings)
        self.su16 = QCheckBox("UTF-16")
        v.addLayout(row(QLabel(t("أقل طول", "min length")), self.smin, self.sfilter, self.su16,
                        button(t("عرض", "Show"), "sm", self.show_strings)))
        self.sout = mono_edit("", 260, True)
        v.addWidget(self.sout)
        wv.addWidget(f)
        f, v = card(t("عارض Hex", "Hex viewer"))
        self.hoff = QLineEdit("0x0")
        self.hoff.setFixedWidth(130)
        self.hoff.returnPressed.connect(self.hex_go)
        self.hinfo = label("", "hint")
        v.addLayout(row(button("◀", "sm", lambda: self.hex_move(-4096)), self.hoff, button(t("اذهب", "Go"), "sm", self.hex_go),
                        button("▶", "sm", lambda: self.hex_move(4096)), self.hinfo))
        self.hout = mono_edit("", 380, True)
        self.hout.setLineWrapMode(self.hout.NoWrap)
        v.addWidget(self.hout)
        wv.addWidget(f)
        f, v = card(t("إصلاح بداية ملف تالف (Header)", "Repair a corrupt header"))
        v.addWidget(label(t("إذا قال التحدي إن الصورة لا تفتح: اختر نوعها الحقيقي، فتكتب الأداة البايتات الصحيحة في أول الملف وتحفظه.",
                            "If the challenge says the image will not open: choose its real type; the tool writes the correct first bytes and saves it."), "hint"))
        self.fix = QComboBox()
        self.fix.addItems([f"{n}  ({' '.join(re.findall('..', h)[:8])})" for n, h, _ in F.HEADER_FIXES])
        v.addLayout(row(self.fix, button(t("أصلح واحفظ", "Repair and save"), None, self.repair)))
        wv.addWidget(f)
        self.work.hide()
        self.v.addWidget(self.work)
        self.end()

    def load_path(self, p):
        with open(p, "rb") as f:
            self.load_bytes(f.read(), os.path.basename(p))

    def load_bytes(self, data, name, quiet=False):
        self.data, self.name, self.off = data, name, 0
        self.win.state["file"] = (data, name)
        with busy():
            self.summary()
            self.flags()
            self.embedded()
            self.zipview()
            self.show_strings()
            self.hex_show()
        self.work.show()

    def summary(self):
        b = self.data
        tn, te = F.detect_type(b)
        fext = self.name.rsplit(".", 1)[-1].lower().replace("jpeg", "jpg") if "." in self.name else ""
        e = F.entropy(b)
        ent_txt = t("عالية: مضغوط أو مشفّر", "high: compressed or encrypted") if e > 7.5 else t("منخفضة: نص أو بيانات بسيطة", "low: text or simple data") if e < 5 else t("متوسطة", "medium")
        rows = [(t("الاسم", "Name"), self.name), (t("الحجم", "Size"), f"{len(b)} bytes"), (t("النوع الحقيقي", "Real type"), tn),
                (t("أول 16 بايت", "First 16 bytes"), b[:16].hex(" ")), ("Entropy", f"{e:.3f} / 8 — {ent_txt}")]
        rows += [(n, hv) for n, hv in C.hashes_of(b) if n in ("MD5", "SHA-256")]
        h = kv_table(rows)
        if te not in ("?", "txt") and fext and fext != te and not (te == "zip" and fext in ("docx", "xlsx", "pptx", "apk", "jar", "odt")):
            h += note("y", t(f"الامتداد .{fext} لا يطابق النوع الحقيقي — غيّر الامتداد إلى .{te}", f"Extension .{fext} does not match the real type — rename to .{te}"))
        if te == "?":
            h += note("r", t("النوع غير معروف. إذا كان يُفترض أن يكون صورة فالـ header تالف: استخدم «إصلاح بداية ملف تالف».",
                             "Unknown type. If it should be an image, the header is broken: use “Repair a corrupt header”."))
            g = F.guess_broken_header(b)
            if g:
                h += note("y", t(f"آثار ملف {g} موجودة في أول الملف — غالباً هذا {g} وبدايته تالفة. اخترتُ {g} لك في «إصلاح بداية ملف تالف».",
                                 f"Traces of a {g} file near the start — most likely a {g} with a broken start. {g} is pre-selected in “Repair a corrupt header”."))
                self.fix.setCurrentIndex([n for n, _, _ in F.HEADER_FIXES].index(g))
        nxt = {"png": ("image", "صورة: افتحها في محلّل الصور.", "Image: open it in the image analyzer."),
               "jpg": ("image", "صورة: افتحها في محلّل الصور، ثم stegseek على Kali.", "Image: open it in the image analyzer, then stegseek on Kali."),
               "gif": ("image", "صورة GIF: افحصها في محلّل الصور.", "GIF: check it in the image analyzer."),
               "bmp": ("image", "صورة: افتحها في محلّل الصور.", "Image: open it in the image analyzer."),
               "pcap": ("guide", "افتحه في Wireshark (دليل الحل ← pcap).", "Open it in Wireshark (guide → pcap)."),
               "pcapng": ("guide", "افتحه في Wireshark (دليل الحل ← pcap).", "Open it in Wireshark (guide → pcap)."),
               "elf": ("guide", "برنامج Linux: strings ثم ltrace ثم Ghidra.", "Linux program: strings, ltrace, then Ghidra."),
               "exe": ("guide", "برنامج Windows: strings ثم Detect It Easy ثم Ghidra أو dnSpyEx.", "Windows program: strings, Detect It Easy, then Ghidra or dnSpyEx."),
               "zip": ("", "أرشيف ZIP: انظر المحتوى أدناه.", "ZIP archive: see the contents below."),
               "pdf": ("", "PDF: افحص strings، وجرّب pdftotext و pdfimages على Kali.", "PDF: check strings; try pdftotext and pdfimages on Kali."),
               "wav": ("guide", "صوت: افتح Spectrogram في Audacity.", "Audio: open the spectrogram in Audacity."),
               "dmp": ("guide", "تفريغ ذاكرة: Volatility.", "Memory dump: Volatility.")}.get(te)
        if nxt:
            act = ""
            if nxt[0] == "image":
                act = f" &nbsp; <a href='openimg:'><b>{t('افتح ←', 'Open →')}</b></a>"
            elif nxt[0]:
                act = f" &nbsp; <a href='goto:{nxt[0]}'><b>{t('افتح ←', 'Open →')}</b></a>"
            h += f"<p><span style='background:#1e8449;color:white'>&nbsp;{t('الخطوة التالية', 'Next step')}&nbsp;</span> {esc(t(nxt[1], nxt[2]))}{act}</p>"
        self.sum.setHtml(h)
        self.sum.fit(360)
        prof = F.entropy_profile(b)
        self.ent.set_data(prof, None, 8, 7.5)

    def flags(self):
        hits = F.flag_search(self.data)
        h = "".join(result_box(k, v) for k, v in hits) if hits else \
            f"<p>{t('لم يُعثر على علم ظاهر (نص، UTF-16، base64، hex، معكوس). قد يكون مضغوطاً أو مدفوناً: انظر الأقسام التالية.', 'No visible flag (text, UTF-16, base64, hex, reversed). It may be compressed or buried: see below.')}</p>"
        self.flag.setHtml(h)
        self.flag.fit(400)

    def embedded(self):
        self.emb = F.embedded(self.data)
        main = F.detect_type(self.data)
        if not self.emb:
            h = f"<p>{t('لا توجد ملفات مدفونة واضحة.', 'No obvious buried files.')} ({t('النوع الأساسي', 'main type')}: {esc(main[0])})</p>"
        else:
            h = (f"<table width='100%' cellspacing='0' cellpadding='5' border='1' style='border-color:#d5dbe4;border-style:solid'>"
                 f"<tr style='background:#eef2f7'><th>offset</th><th>{t('النوع', 'Type')}</th><th></th></tr>")
            for i, (o, n, e) in enumerate(self.emb[:60]):
                extra = t(" — قد تكون صورة مصغّرة thumbnail", " — may be the EXIF thumbnail") if main[1] == "jpg" and e == "jpg" else ""
                h += (f"<tr><td dir='ltr' style='font-family:{MONO}'>0x{o:x} ({o})</td><td>{esc(n)}{extra}</td>"
                      f"<td><a href='carve:{i}'>{t('استخرج واحفظ', 'Carve & save')}</a> · <a href='carveopen:{i}'>{t('افتح هنا', 'Open here')}</a>"
                      f" · <a href='hex:{o}'>hex</a></td></tr>")
            h += "</table>"
        self.embb.setHtml(h)
        self.embb.fit(360)

    def zipview(self):
        b = self.data
        if not (b[:4] in (b"PK\x03\x04", b"PK\x05\x06")):
            self.zcard.hide()
            return
        self.zcard.show()
        z = F.zip_list(b)
        if not z:
            self.zipb.setHtml(f"<p>{t('لا يوجد فهرس ZIP (الملف مقطوع؟) — جرّب binwalk -e على Kali.', 'No ZIP directory (truncated?) — try binwalk -e on Kali.')}</p>")
            self.zipb.fit()
            return
        ents, com = z
        self.zip = ents
        h = ""
        if any(e["flags"] & 1 for e in ents):
            h += note("r", t("الأرشيف محمي بكلمة سر. الأسماء ظاهرة، والمحتوى يحتاج كسر كلمة السر على Kali:",
                             "Password-protected. Names are visible; the content needs the password cracked on Kali:"))
            h += code_block("zip2john f.zip > h.txt && john h.txt --wordlist=/usr/share/wordlists/rockyou.txt")
        if com:
            h += f"<p><b>{t('تعليق الأرشيف', 'Archive comment')}:</b> {mark_flags(com)}</p>"
        h += (f"<table width='100%' cellspacing='0' cellpadding='5' border='1' style='border-color:#d5dbe4;border-style:solid'>"
              f"<tr style='background:#eef2f7'><th>{t('الاسم', 'Name')}</th><th>{t('الحجم', 'Size')}</th><th>{t('مضغوط', 'Packed')}</th><th></th></tr>")
        for i, e in enumerate(ents):
            lock = " [locked]" if e["flags"] & 1 else ""
            act = "" if e["flags"] & 1 or e["name"].endswith("/") else f"<a href='unzip:{i}'>{t('افتح هنا', 'Open here')}</a> · <a href='unzipsave:{i}'>{t('احفظ', 'Save')}</a>"
            comment = f"<br><span style='color:{MUTE}'>comment: {mark_flags(e['comment'])}</span>" if e["comment"] else ""
            h += f"<tr><td dir='ltr'>{mark_flags(e['name'])}{comment}</td><td>{e['usize']}</td><td>{e['csize']}{lock}</td><td>{act}</td></tr>"
        self.zipb.setHtml(h + "</table>")
        self.zipb.fit(400)

    def unzip(self, i, open_here):
        e = self.zip[i]
        out = F.zip_extract(self.data, e)
        if out is None:
            self.win.toast(t("طريقة ضغط غير مدعومة — استخدم unzip على Kali", "Unsupported method — use unzip on Kali"))
            return
        base = e["name"].split("/")[-1]
        if not open_here:
            save_bytes(self, base, out)
        elif F.detect_type(out)[1] in F.IMAGE_EXT:
            self.win.show_tab("image")
            self.win.pages["image"].load_bytes(out, base)
        else:
            self.load_bytes(out, base)
            self.scroll.verticalScrollBar().setValue(0)

    def carve(self, i, open_here):
        o, n, e = self.emb[i]
        part = self.data[o:F.carve_end(self.data, o, e)]
        name = f"carved_0x{o:x}.{e}"
        if not open_here:
            save_bytes(self, name, part)
        elif e in F.IMAGE_EXT:
            self.win.show_tab("image")
            self.win.pages["image"].load_bytes(part, name)
        else:
            self.load_bytes(part, name)
            self.scroll.verticalScrollBar().setValue(0)

    def show_strings(self):
        if self.data is None:
            return
        lst = F.strings(self.data, self.smin.value(), self.su16.isChecked())
        flt = self.sfilter.text().lower()
        if flt:
            lst = [x for x in lst if flt in x[1].lower()]
        total = len(lst)
        self.sout.setPlainText(f"{total} strings{' (first 3000)' if total > 3000 else ''}\n" +
                               "\n".join(f"{o:08x}  {s}" for o, s in lst[:3000]))

    def hex_show(self):
        b = self.data
        self.off = max(0, min(self.off, max(0, len(b) - 1) & ~15))
        lines = []
        for o in range(self.off, min(len(b), self.off + 4096), 16):
            chunk = b[o:o + 16]
            lines.append(f"{o:08x}  {chunk.hex(' '):<47}  " + "".join(chr(c) if 32 <= c < 127 else "." for c in chunk))
        self.hout.setPlainText("\n".join(lines))
        self.hoff.setText(f"0x{self.off:x}")
        self.hinfo.setText(f"{self.off} – {min(len(b), self.off + 4096)} / {len(b)}")

    def hex_move(self, d):
        if self.data is not None and 0 <= self.off + d < len(self.data):
            self.off += d
            self.hex_show()

    def hex_go(self):
        if self.data is None:
            return
        s = self.hoff.text().strip()
        try:
            self.off = (int(s, 16) if s.lower().startswith("0x") else int(s)) // 16 * 16
        except ValueError:
            self.off = 0
        self.hex_show()

    def repair(self):
        if self.data is None:
            return
        n, h, ext = F.HEADER_FIXES[self.fix.currentIndex()]
        fixed = bytes.fromhex(h) + self.data[len(h) // 2:]
        save_bytes(self, os.path.splitext(self.name)[0] + "_fixed." + ext, fixed)


# =================================================================== RSA
class RsaPage(Page):
    def __init__(self, win):
        super().__init__(win, t("4 · RSA والرياضيات", "4 · RSA & math"))
        self.v.addLayout(when_box(
            t("يعطيك التحدي أرقاماً بأسماء n و e و c (وأحياناً p و q أو d).", "the challenge gives you numbers called n, e and c (sometimes p and q or d)."),
            t("أرقام n ضخمة جداً بلا ثغرة؛ جرّب factordb.com ثم RsaCtfTool على Kali.", "very large n with no weakness; try factordb.com and then RsaCtfTool on Kali.")))
        f, v = card()
        v.addWidget(label(t("ضع ما لديك فقط واترك الباقي فارغاً. يقبل أرقاماً عشرية أو hex تبدأ بـ 0x.",
                            "Fill only what you have; leave the rest empty. Decimal or 0x-hex accepted."), "hint"))
        g = QGridLayout()
        self.f = {}
        for i, k in enumerate("necdpq"):
            opt = "" if k in "nec" else f" ({t('اختياري', 'optional')})"
            g.addWidget(QLabel(f"<b>{k}</b>{opt}"), (i // 2) * 2, i % 2)
            e = mono_edit("", 62)
            self.f[k] = e
            g.addWidget(e, (i // 2) * 2 + 1, i % 2)
        self.f["e"].setPlainText("65537")
        v.addLayout(g)
        v.addLayout(row(button(t("⚡ حل تلقائي (جرّب كل الهجمات المعروفة)", "⚡ Auto-solve (try the known attacks)"), "go", self.solve),
                        button(t("مسح", "Clear"), "lite", self.clear)))
        self.out = Browser(self.link, 0)
        self.out.hide()
        v.addWidget(self.out)
        self.v.addWidget(f)

        f, v = card(t("حاسبة رياضية (أرقام كبيرة)", "Math calculator (big numbers)"))
        self.ma, self.mb, self.mm = (QLineEdit() for _ in range(3))
        for e in (self.ma, self.mb, self.mm):
            e.setLayoutDirection(Qt.LeftToRight)
        v.addLayout(row(QLabel("a"), self.ma, QLabel("b"), self.mb, QLabel("m"), self.mm, stretch=False))
        ops = [("gcd(a,b)", "gcd"), ("a⁻¹ mod m", "inv"), ("a^b mod m", "pow"), ("⌊a^(1/b)⌋", "root"), ("a×b", "mul"),
               ("a÷b , a mod b", "div"), ("is a prime?", "prime"), ("long_to_bytes(a)", "l2b"), ('bytes_to_long("a")', "b2l")]
        h = QHBoxLayout()
        for txt, op in ops:
            h.addWidget(button(txt, "sm", lambda _, o=op: self.math(o)))
        h.addStretch(1)
        v.addLayout(h)
        self.mout = mono_edit("", 70, True)
        v.addWidget(self.mout)
        v.addWidget(label(t("نظرية البواقي الصينية (CRT): سطر لكل معادلة — الباقي ثم المقياس، مثلاً: 2 3",
                            "Chinese remainder theorem (CRT): one line per congruence — remainder then modulus, e.g. 2 3"), "hint"))
        self.crt_in = mono_edit("", 90)
        self.crt_in.setPlainText("2 3\n3 5\n2 7")
        v.addWidget(self.crt_in)
        self.crt_root = QCheckBox(t("ثم الجذر e (هجوم Håstad)", "then e-th root (Håstad attack)"))
        self.crt_e = QLineEdit("3")
        self.crt_e.setFixedWidth(60)
        v.addLayout(row(button("CRT", None, self.do_crt), self.crt_root, self.crt_e))
        self.crt_out = mono_edit("", 90, True)
        v.addWidget(self.crt_out)
        self.v.addWidget(f)
        self.end()

    def fill_from_text(self, s):
        for k in "necpqd":
            m = re.search(r"(?:^|[\s,])" + k + r"\s*[=:]\s*(0x[0-9a-fA-F]+|\d+)", s, re.M | re.I)
            if m:
                self.f[k].setPlainText(m.group(1))

    def clear(self):
        for k, e in self.f.items():
            e.setPlainText("65537" if k == "e" else "")
        self.out.hide()

    def solve(self):
        try:
            vals = {k: C.parse_big(e.toPlainText()) for k, e in self.f.items()}
        except ValueError as er:
            self.out.setHtml(f"<p>{esc(er)}</p>")
            self.out.show()
            return
        with busy():
            log, res = C.rsa_solve(**vals)
        h = ""
        for ok, en, ar in log:
            sym = {True: "<b style='color:#1e8449'>✔</b>", False: "<b style='color:#b03a2e'>✘</b>", "kali": "<b style='color:#367bf0'>➜</b>"}.get(ok, "•")
            h += f"<p>{sym} {esc(t(ar, en))}</p>"
        if res and "m" in res:
            txt = C.b2s(C.long_to_bytes(res["m"]))
            h += result_box("m (text)", txt if C.printable_ratio(txt) > 0.7 else t("(النص غير مقروء — ربما طبقة أخرى أو padding)", "(not readable — maybe another layer or padding)"))
            rows = [("m", res["m"]), ("m hex", hex(res["m"]))]
            for k in ("d", "p", "q"):
                if res.get(k):
                    rows.append((k, res[k]))
            h += kv_table(rows)
        elif res:
            h += kv_table([("p", res["p"]), ("q", res["q"])])
        self.out.setHtml(h)
        self.out.show()
        self.out.fit(600)

    def math(self, op):
        try:
            A = lambda: C.parse_big(self.ma.text())
            B = lambda: C.parse_big(self.mb.text())
            M = lambda: C.parse_big(self.mm.text())
            if op == "gcd":
                r = C.math.gcd(A(), B())
            elif op == "inv":
                r = pow(A(), -1, M())
            elif op == "pow":
                r = pow(A(), B(), M())
            elif op == "root":
                k = B() or 2
                x = C.iroot(A(), k)
                r = f"{x}   ({'exact ✓' if x ** k == A() else 'not exact'})"
            elif op == "mul":
                r = A() * B()
            elif op == "div":
                r = f"{A() // B()}  ,  remainder {A() % B()}"
            elif op == "prime":
                r = "prime ✓" if C.is_probable_prime(A()) else "composite ✘"
            elif op == "l2b":
                r = C.b2s(C.long_to_bytes(A()))
            else:
                r = C.bytes_to_long(self.ma.text().encode())
            self.mout.setPlainText(str(r))
        except Exception as e:
            self.mout.setPlainText(f"Error: {e}")

    def do_crt(self):
        try:
            lines = [ln.split() for ln in self.crt_in.toPlainText().strip().splitlines() if ln.strip()]
            x, M = C.crt([C.parse_big(a) for a, _ in lines], [C.parse_big(b) for _, b in lines])
            s = f"x = {x}\nM = {M}"
            if self.crt_root.isChecked():
                e = int(self.crt_e.text() or 3)
                r = C.iroot(x, e)
                s += f"\n\n{e}-th root = {r} {'(exact ✓)' if r ** e == x else '(not exact)'}\ntext: {C.b2s(C.long_to_bytes(r))}"
            self.crt_out.setPlainText(s)
        except Exception as e:
            self.crt_out.setPlainText(f"Error: {e}")


# =================================================================== CONVERTERS
class ConvertPage(Page):
    def __init__(self, win):
        super().__init__(win, t("5 · محوّلات و JWT والهاش", "5 · Converters, JWT and hashes"))
        self.v.addLayout(when_box(
            t("تريد تحويل رقم بين الأنظمة، نص إلى hex أو binary، قراءة timestamp، فك JWT من الكوكيز، أو حساب هاش.",
              "you need number base conversion, text to hex or binary, a timestamp, a JWT from a cookie, or a hash."),
            t("النص المجهول: ابدأ بكاشف التشفير (1).", "unknown text: start with the cipher detector (1).")))
        g = QGridLayout()
        g.setSpacing(12)
        f, v = card(t("الأنظمة العددية", "Number bases"))
        self.nb = QLineEdit()
        self.nb.setPlaceholderText("0x666c6167 / 1100110 / 1718378855")
        self.nb.setLayoutDirection(Qt.LeftToRight)
        self.nbf = QComboBox()
        self.nbf.addItems(["auto", "dec", "hex", "bin", "oct"])
        v.addLayout(row(self.nb, self.nbf, stretch=False))
        self.nbo = Browser(self.link, 60)
        v.addWidget(self.nbo)
        self.nb.textChanged.connect(self.numbase)
        self.nbf.currentIndexChanged.connect(self.numbase)
        g.addWidget(f, 0, 0)
        f, v = card(t("نص ⇄ ترميزات", "Text ⇄ encodings"))
        self.tx = QLineEdit()
        self.tx.setPlaceholderText("flag{abc}")
        self.tx.setLayoutDirection(Qt.LeftToRight)
        self.tx.textChanged.connect(self.textenc)
        v.addWidget(self.tx)
        self.txo = Browser(self.link, 60)
        v.addWidget(self.txo)
        g.addWidget(f, 0, 1)
        f, v = card("JWT")
        self.jwt = mono_edit("eyJhbGciOi...", 80)
        self.jwt.textChanged.connect(self.jwt_dec)
        v.addWidget(self.jwt)
        self.jwto = Browser(self.link, 60)
        v.addWidget(self.jwto)
        g.addWidget(f, 1, 0)
        f, v = card("Unix timestamp")
        self.ts = QLineEdit()
        self.ts.setPlaceholderText("1700000000")
        self.ts.setLayoutDirection(Qt.LeftToRight)
        self.ts.textChanged.connect(self.tstamp)
        v.addLayout(row(self.ts, button(t("الآن", "now"), "sm", lambda: self.ts.setText(str(int(datetime.datetime.now().timestamp())))), stretch=False))
        self.tso = Browser(self.link, 60)
        v.addWidget(self.tso)
        g.addWidget(f, 1, 1)
        self.v.addLayout(g)
        f, v = card(t("حساب الهاش لنص", "Hash a text"))
        self.hs = QLineEdit()
        self.hs.setPlaceholderText("password123")
        self.hs.setLayoutDirection(Qt.LeftToRight)
        self.hs.textChanged.connect(self.hashes)
        v.addWidget(self.hs)
        v.addWidget(label(t("مفيد للتأكد: هل الهاش في التحدي هو هاش لكلمة تخمّنها؟ (لهاش ملف استخدم محلّل الملفات)",
                            "Check whether a challenge hash matches a guessed word (for a file hash use the file analyzer)."), "hint"))
        self.hso = Browser(self.link, 60)
        v.addWidget(self.hso)
        self.v.addWidget(f)
        self.end()

    def _kv_copy(self, rows):
        return "<table cellspacing='0' cellpadding='4'>" + "".join(
            f"<tr><td style='color:{MUTE}'>{esc(k)}</td><td dir='ltr' style='font-family:{MONO}'>{mark_flags(str(v))}</td>"
            f"<td><a href='copy:{keep(str(v))}'>⧉</a></td></tr>" for k, v in rows) + "</table>"

    def numbase(self):
        s = re.sub(r"[\s_]", "", self.nb.text())
        if not s:
            self.nbo.setHtml("")
            return
        base = self.nbf.currentText()
        try:
            if base == "auto":
                if re.fullmatch(r"0[xX][0-9a-fA-F]+|0[bB][01]+|0[oO][0-7]+", s):
                    n = int(s, 0)
                elif re.fullmatch(r"[01]{8,}", s):
                    n = int(s, 2)
                elif re.fullmatch(r"\d+", s):
                    n = int(s)
                else:
                    n = int(s, 16)
            else:
                n = int(re.sub(r"^0[xbo]", "", s, flags=re.I), {"dec": 10, "hex": 16, "bin": 2, "oct": 8}[base])
            txt = C.long_to_bytes(n).decode("latin-1")
            rows = [("dec", n), ("hex", hex(n)), ("bin", bin(n)[2:]), ("oct", oct(n)[2:]),
                    ("ASCII (long_to_bytes)", txt if C.printable_ratio(txt) > 0.8 else t("(غير مقروء)", "(not printable)"))]
            self.nbo.setHtml(self._kv_copy(rows))
        except ValueError:
            self.nbo.setHtml(f"<p>{t('رقم غير صالح', 'invalid number')}</p>")
        self.nbo.fit(300)

    def textenc(self):
        s = self.tx.text()
        if not s:
            self.txo.setHtml("")
            return
        b = s.encode()
        rows = [("Hex", b.hex()), ("Hex (spaced)", b.hex(" ")), ("Binary", " ".join(f"{x:08b}" for x in b)),
                ("Decimal", " ".join(map(str, b))), ("Base64", base64.b64encode(b).decode()), ("Base32", base64.b32encode(b).decode()),
                ("URL", C.urllib.parse.quote(s)), ("ROT13", C.caesar(s, 13)), ("Morse", C.to_morse(s)),
                ("long (bytes_to_long)", C.bytes_to_long(b)), ("Reverse", s[::-1])]
        self.txo.setHtml(self._kv_copy(rows))
        self.txo.fit(420)

    def jwt_dec(self):
        s = self.jwt.toPlainText().strip()
        if not s:
            self.jwto.setHtml("")
            return
        parts = s.split(".")
        if len(parts) < 2:
            self.jwto.setHtml(f"<p>{t('ليس JWT (يجب أن يكون 3 أجزاء بينها نقاط)', 'Not a JWT (needs 3 dot-separated parts)')}</p>")
            self.jwto.fit()
            return

        def dec(p):
            b = C.from_base64(p)
            return C.b2s(b) if b else "?"

        def pretty(x):
            try:
                return json.dumps(json.loads(x), indent=2, ensure_ascii=False)
            except ValueError:
                return x

        hd, pl = dec(parts[0]), dec(parts[1])
        h = f"<p><b>Header</b></p>{code_block(pretty(hd))}<p><b>Payload</b></p>{code_block(pretty(pl))}"
        notes = []
        try:
            alg = json.loads(hd).get("alg")
            notes.append(f"alg = <b>{esc(alg)}</b>")
            if str(alg).lower() == "none":
                notes.append(t("التوقيع معطّل (none)!", "signature disabled (none)!"))
            if str(alg).startswith("HS"):
                notes.append(t("HS = سر مشترك؛ إن كان ضعيفاً يمكن تخمينه بـ jwt_tool أو hashcat -m 16500 على Kali.",
                               "HS = shared secret; a weak one can be guessed with jwt_tool or hashcat -m 16500 on Kali."))
        except (ValueError, AttributeError):
            pass
        try:
            pj = json.loads(pl)
            for k in ("exp", "iat", "nbf"):
                if k in pj:
                    notes.append(f"{k} = {datetime.datetime.utcfromtimestamp(pj[k]).isoformat()}Z")
        except (ValueError, TypeError, OSError, OverflowError):
            pass
        h += f"<p style='color:{MUTE}'>{' · '.join(notes)}</p>"
        self.jwto.setHtml(h)
        self.jwto.fit(500)

    def tstamp(self):
        s = self.ts.text().strip()
        if not s:
            self.tso.setHtml("")
            return
        try:
            n = float(s)
            if n > 1e14:
                n /= 1000
            secs = n / 1000 if n > 1e11 else n
            d = datetime.datetime.fromtimestamp(secs, datetime.timezone.utc)
            rows = [("UTC", d.isoformat()), (t("محلي", "Local"), d.astimezone().isoformat()),
                    (t("الوحدة", "Unit"), "milliseconds" if n > 1e11 else "seconds")]
        except (ValueError, OSError, OverflowError):
            try:
                d = datetime.datetime.fromisoformat(s)
                rows = [("Unix", int(d.timestamp()))]
            except ValueError:
                rows = [("!", t("غير صالح", "invalid"))]
        self.tso.setHtml(self._kv_copy(rows))
        self.tso.fit(200)

    def hashes(self):
        s = self.hs.text()
        self.hso.setHtml(self._kv_copy(C.hashes_of(s.encode())) if s else "")
        self.hso.fit(300)


# =================================================================== GUIDE / COMMANDS / ABOUT
class GuidePage(Page):
    def __init__(self, win):
        super().__init__(win, t("دليل الحل: ماذا أفعل بالترتيب؟", "Solving guide: what to do, in order"))
        self.v.addWidget(label(f"<span style='color:{NAVY}'>●</span> {t('خطوة داخل هذه الأداة (اضغط «افتح»)', 'step inside this tool (press Open)')}"
                               f" &nbsp;&nbsp; <span style='color:#367bf0'>●</span> {t('خطوة على Kali أو خارج الأداة', 'step on Kali or outside the tool')}", "hint"))
        box = QToolBox()
        for gi, (ic, title, steps) in enumerate(GUIDE):
            h = ""
            for i, (kind, ar, en, x) in enumerate(steps, 1):
                col = NAVY if kind == "t" else "#367bf0"
                h += f"<p><span style='background:{col};color:white;font-weight:bold'>&nbsp;{i}&nbsp;</span> {esc(t(ar, en))}"
                if kind == "t":
                    h += f" &nbsp; <a href='goto:{x}'><b>{t('افتح', 'Open')}</b></a></p>"
                elif kind == "k":
                    h += f"</p>{code_block(x)}<p style='margin-top:0'><a href='copy:{keep(x)}'>{t('نسخ الأمر', 'Copy command')}</a></p>"
                else:
                    h += "</p>"
            b = Browser(self.link, 0)
            b.setHtml(h)
            b.setMinimumHeight(min(420, 70 + 62 * len(steps)))
            box.addItem(b, f"  {gi + 1}.   {t(*title)}")
        box.setMinimumHeight(900)
        self.v.addWidget(box)
        self.end()


class CmdsPage(Page):
    def __init__(self, win):
        super().__init__(win, t("أوامر Kali الجاهزة", "Ready Kali commands"))
        self.v.addWidget(label(t("هذه للأدوات التي لا تعمل داخل الأداة. اضغط «نسخ» والصق في الطرفية، وغيّر اسم الملف.",
                                 "For tools that do not run inside MIFTAH. Press Copy, paste in the terminal and change the file name."), "hint"))
        self.q = QLineEdit()
        self.q.setPlaceholderText("search: zip, pcap, steg, rsa, sql…")
        self.q.textChanged.connect(self.fill)
        self.cat = QComboBox()
        self.cat.addItems([t(a, e) for _, a, e in CATS])
        self.cat.currentIndexChanged.connect(self.fill)
        self.v.addLayout(row(self.q, self.cat, stretch=False))
        self.tbl = QTableWidget(0, 3)
        self.tbl.setHorizontalHeaderLabels([t("الوصف", "What"), t("الأمر", "Command"), ""])
        self.tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.tbl.verticalHeader().hide()
        self.tbl.setEditTriggers(QTableWidget.NoEditTriggers)
        self.tbl.setMinimumHeight(620)
        self.v.addWidget(self.tbl)
        self.fill()
        self.end()

    def fill(self):
        q = self.q.text().lower()
        cat = CATS[self.cat.currentIndex()][0]
        rows = [c for c in CMDS if (cat == "all" or c[0] == cat) and (not q or q in (" ".join(c)).lower())]
        self.tbl.setRowCount(len(rows))
        for i, (c, ar, en, cmd) in enumerate(rows):
            self.tbl.setItem(i, 0, QTableWidgetItem(f"[{c}]  {t(ar, en)}"))
            it = QTableWidgetItem(cmd)
            it.setFont(QFont(MONO, 10))
            it.setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
            self.tbl.setItem(i, 1, it)
            self.tbl.setCellWidget(i, 2, button(t("نسخ", "Copy"), "sm", lambda _, x=cmd: self.win.copy(x)))
        self.tbl.resizeRowsToContents()


class AboutPage(Page):
    def __init__(self, win):
        super().__init__(win, t("عن الأداة", "About"))
        dev = QFrame()
        dev.setStyleSheet(f"QFrame{{background:{NAVY};border-radius:10px;border-bottom:5px solid {AMBER}}} QLabel{{color:white;background:transparent;border:none}}")
        h = QHBoxLayout(dev)
        h.setContentsMargins(20, 18, 20, 18)
        av = QLabel("MT")
        av.setFixedSize(76, 76)
        av.setAlignment(Qt.AlignCenter)
        av.setStyleSheet(f"background:{AMBER};color:{NAVY};border-radius:38px;font-size:28px;font-weight:600")
        h.addWidget(av)
        info = QLabel(f"<span style='font-size:21px;font-weight:600'>{t(AUTHOR_AR, AUTHOR)}</span><br>"
                      f"{t(AFFILIATION_AR, AFFILIATION)}<br>"
                      f"<span style='color:#ffd666'>{EMAIL}</span> &nbsp;·&nbsp; ORCID <span style='color:#ffd666'>{ORCID}</span>")
        info.setWordWrap(True)
        info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        h.addWidget(info, 1)
        self.v.addWidget(dev)
        f, v = card(t("عن مفتاح", "About MIFTAH"))
        v.addWidget(label(t(
            "مفتاح عدّة مساعدة لمسابقات CTF من نوع Jeopardy، صُمّمت لطلاب الأمن السيبراني. برنامج واحد يعمل بدون تثبيت وبدون إنترنت، ولا يرسل أي بيانات إلى خارج الجهاز.",
            "MIFTAH is a helper toolkit for Jeopardy-style CTF competitions, built for cyber-security students. One program, no installation, no internet, and it sends no data off the computer.")))
        v.addWidget(label(t(
            "الأدوات: كاشف التشفير والترميز مع فك متعدد الطبقات، حل Vigenère، تحليل XOR، محلّل الصور (طبقات البتات، LSB، EXIF، بنية PNG/JPEG وإصلاح أبعاد PNG)، محلّل الملفات (التوقيعات، الملفات المدفونة، ZIP، strings، hex، الإنتروبيا، إصلاح الـ header)، حل RSA (Fermat، Pollard rho، Wiener، الأس الصغير، Håstad)، المحوّلات، JWT والهاش.",
            "Tools: cipher and encoding detector with multi-layer decoding, Vigenère solver, XOR analysis, image analyzer (bit planes, LSB, EXIF, PNG/JPEG structure and PNG size repair), file analyzer (signatures, buried files, ZIP, strings, hex, entropy, header repair), RSA solver (Fermat, Pollard rho, Wiener, small exponent, Håstad), converters, JWT and hashes.")))
        v.addWidget(label(f"{t('للاستخدام التعليمي في المسابقات والمختبرات فقط.', 'For educational use in competitions and labs only.')} · v{__version__} · MIT License", "hint"))
        self.v.addWidget(f)
        self.end()


# =================================================================== MAIN WINDOW
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.state = {"image": None, "file": None, "tab": "home", "decode": ""}
        self.setWindowTitle(f"{APP_NAME} {APP_NAME_AR} — CTF Toolkit · {AUTHOR}")
        self.setWindowIcon(QIcon(resource("assets", "miftah.png")))
        self.resize(1320, 860)
        self.build()

    def build(self):
        QApplication.instance().setLayoutDirection(Qt.RightToLeft if lang() == "ar" else Qt.LeftToRight)
        root = QWidget()
        v = QVBoxLayout(root)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)
        # header
        hd = QFrame()
        hd.setObjectName("header")
        hl = QHBoxLayout(hd)
        hl.setContentsMargins(16, 8, 16, 8)
        logo = QLabel()
        logo.setPixmap(QPixmap(resource("assets", "miftah.png")).scaled(42, 42, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        hl.addWidget(logo)
        nm = QVBoxLayout()
        nm.setSpacing(0)
        a = QLabel(f"{APP_NAME} · {APP_NAME_AR}")
        a.setObjectName("appname")
        b = QLabel(t("عدّة أدوات مسابقات CTF — تعمل بدون إنترنت", "CTF helper toolkit — works offline"))
        b.setObjectName("sub")
        nm.addWidget(a)
        nm.addWidget(b)
        hl.addLayout(nm)
        hl.addStretch(1)
        dev = QLabel(f"{t('تطوير: ' + AUTHOR_AR, 'Developed by ' + AUTHOR)}<br><span style='color:#ffd666'>{EMAIL}</span> · ORCID <span style='color:#ffd666'>{ORCID}</span>")
        dev.setObjectName("dev")
        dev.setAlignment(Qt.AlignRight if lang() == "en" else Qt.AlignLeft)
        hl.addWidget(dev)
        lb = button("English" if lang() == "ar" else "العربية", "langbtn", self.toggle_lang)
        hl.addWidget(lb)
        v.addWidget(hd)
        # body
        body = QHBoxLayout()
        body.setSpacing(0)
        nav = QFrame()
        nav.setObjectName("nav")
        nav.setFixedWidth(220)
        nv = QVBoxLayout(nav)
        nv.setContentsMargins(0, 10, 0, 10)
        nv.setSpacing(0)
        self.stack = QStackedWidget()
        self.navb, self.pages = {}, {}
        grp = QButtonGroup(self)
        classes = {"home": HomePage, "decode": DecodePage, "image": ImagePage, "file": FilePage, "rsa": RsaPage,
                   "convert": ConvertPage, "guide": GuidePage, "cmds": CmdsPage, "about": AboutPage}
        for key, num, names in TABS:
            if key in ("decode", "guide"):
                sep = QFrame()
                sep.setFixedHeight(1)
                sep.setStyleSheet("background:#2b4a75;margin:6px 14px")
                nv.addWidget(sep)
            bt = QPushButton(f"  {num}    {t(*names)}".replace("&", "&&"))
            bt.setObjectName("navbtn")
            bt.setCheckable(True)
            bt.setCursor(Qt.PointingHandCursor)
            bt.setStyleSheet("text-align:right" if lang() == "ar" else "text-align:left")
            bt.clicked.connect(lambda _, k=key: self.show_tab(k))
            grp.addButton(bt)
            nv.addWidget(bt)
            self.navb[key] = bt
        nv.addStretch(1)
        for key, _, _ in TABS:
            pg = classes[key](self)
            self.pages[key] = pg
            self.stack.addWidget(pg)
        body.addWidget(nav)
        body.addWidget(self.stack, 1)
        v.addLayout(body, 1)
        # footer
        ft = QFrame()
        ft.setObjectName("footer")
        fl = QHBoxLayout(ft)
        fl.setContentsMargins(10, 4, 10, 4)
        self.status = QLabel("")
        fl.addWidget(QLabel(f"{APP_NAME} v{__version__} · {t('تطوير ' + AUTHOR_AR, 'Developed by ' + AUTHOR)} · {EMAIL} · ORCID {ORCID}"))
        fl.addStretch(1)
        fl.addWidget(self.status)
        v.addWidget(ft)
        self.setCentralWidget(root)
        # restore state
        if self.state.get("decode"):
            self.pages["decode"].inp.setPlainText(self.state["decode"])
        img, fil = self.state.get("image"), self.state.get("file")
        if img:
            self.pages["image"].load_bytes(*img)
        if fil:
            self.pages["file"].load_bytes(*fil)
        self.show_tab(self.state.get("tab", "home"))

    def toggle_lang(self):
        self.state["decode"] = self.pages["decode"].inp.toPlainText()
        set_lang("en" if lang() == "ar" else "ar")
        self.build()

    def show_tab(self, key):
        self.state["tab"] = key
        self.navb[key].setChecked(True)
        self.stack.setCurrentWidget(self.pages[key])

    def route_file(self, path):
        with open(path, "rb") as f:
            data = f.read()
        name = os.path.basename(path)
        if F.detect_type(data)[1] in F.IMAGE_EXT or name.lower().endswith((".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp")):
            self.show_tab("image")
            self.pages["image"].load_bytes(data, name)
        else:
            self.show_tab("file")
            self.pages["file"].load_bytes(data, name)

    def toast(self, msg):
        self.status.setText(f"<span style='color:{AMBER}'>{esc(msg)}</span>")
        QTimer.singleShot(3000, lambda: self.status.setText(""))

    def copy(self, text):
        QApplication.clipboard().setText(text)
        self.toast(t("تم النسخ ✓", "Copied ✓"))

    def on_link(self, url):
        kind, _, val = url.partition(":")
        if kind == "copy":
            self.copy(str(PAYLOAD.get(val, "")))
        elif kind == "use":
            self.pages["decode"].inp.setPlainText(str(PAYLOAD.get(val, "")))
            self.show_tab("decode")
            self.toast(t("وُضع في المدخل", "Placed in input"))
        elif kind == "goto":
            self.show_tab(val)
        elif kind == "lsb":
            self.pages["image"].lsb_full(int(val))
        elif kind in ("carve", "carveopen"):
            self.pages["file"].carve(int(val), kind == "carveopen")
        elif kind in ("unzip", "unzipsave"):
            self.pages["file"].unzip(int(val), kind == "unzip")
        elif kind == "hex":
            fp = self.pages["file"]
            fp.off = int(val) // 16 * 16
            fp.hex_show()
            fp.scroll.ensureWidgetVisible(fp.hout)
        elif kind == "openimg":
            fp = self.pages["file"]
            self.show_tab("image")
            self.pages["image"].load_bytes(fp.data, fp.name)


def main():
    if hasattr(Qt, "AA_EnableHighDpiScaling"):
        QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
        QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyleSheet(QSS)
    w = MainWindow()
    w.show()
    sys.exit(app.exec_())
