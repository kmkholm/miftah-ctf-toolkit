<p align="center"><img src="miftah/assets/miftah.png" width="96" alt="MIFTAH logo"></p>

<h1 align="center">MIFTAH · مفتاح</h1>
<p align="center"><b>An offline, bilingual (Arabic / English) helper toolkit for Jeopardy-style CTF competitions</b></p>
<p align="center">Developed by <b>Dr. Mohammed Tawfik</b> · kmkhol01@gmail.com · ORCID <a href="https://orcid.org/0000-0002-1227-387X">0000-0002-1227-387X</a><br>
Department of Cyber Security and Cloud Computing, Faculty of IT, Ajloun National University, Jordan</p>

<p align="center"><img src="docs/en_home.png" width="860" alt="MIFTAH start page"></p>

## Download

Download **[`windows/MIFTAH.exe`](windows/MIFTAH.exe)** (press the download button on that page), or get it from **[Releases](../../releases/latest)**. Windows 10/11, 64-bit.
Double-click it. Nothing to install, no Python, no internet. No data leaves the computer.

> Windows SmartScreen may warn about an unsigned program: choose **More info → Run anyway**.

## What is inside

| # | Tool | Use it when | Not for |
|---|------|-------------|---------|
| ★ | **Start here** | You do not know where to begin: drop the file or paste the text and MIFTAH opens the right tool. Set your competition's flag format (e.g. `ANU{...}`) to highlight it everywhere. | — |
| 1 | **Cipher & encoding detector** | Strange text: Base64/32/58/85 (incl. **custom-alphabet Base64**), hex, binary, Morse, ROT13/47, Caesar, Atbash, Affine, Vigenère (auto-solve), **Beaufort**, **monoalphabetic substitution solver**, rail fence, Bacon, Brainfuck/Ook!, Braille, XOR (incl. **repeating-key auto-break**), hash-type identification. Multi-layer auto-decoding shows the chain (e.g. Base64 → Hex). | Files, images, big RSA numbers |
| 2 | **Image analyzer** | PNG/JPG/BMP/GIF steganography: EXIF/GPS, PNG chunks and CRC, wrong PNG height repair, data after the image end, 39 bit/colour planes (like StegSolve), LSB auto-scan and manual extraction (like zsteg), **colour palette, colour-grid → text, GIF frame splitter, two-image XOR/diff compare**. | steghide passwords (use stegseek), QR codes (zbarimg) |
| 3 | **File analyzer** | Unknown or broken files: real type, extension mismatch, entropy chart, flag search (text, UTF-16, Base64, hex, reversed), buried files with carving (like binwalk), ZIP listing and extraction, strings, hex viewer, header repair. | Deep memory or binary analysis |
| 4 | **RSA & math** | Numbers n, e, c: small factors, Fermat, Pollard rho, Wiener, small exponent, known p/q/d; big-number calculator, CRT and Håstad. | Very large n with no weakness |
| 5 | **Converters & JWT** | Number bases, text encodings, JWT decoding with alg hints, Unix timestamps, hashes, and ranked **hash-type identification** (MD5…Argon2, bcrypt, Django, NetNTLM, Kerberos) with the matching hashcat/john mode. | — |
| 6 | **Audio analyzer** | WAV sound files: **spectrogram** (text/drawings hidden in the sound), **DTMF** phone-tone decoding, and **Morse from audio**. | MP3/OGG (convert to WAV first), steghide-password audio |
| 7 | **Network / pcap** | pcap / pcapng captures: protocol summary, top talkers, **HTTP requests, DNS queries, cleartext credentials** (HTTP Basic, FTP, POST bodies), flags in payloads, and **VLAN / QinQ tags with per-VLAN ICMP covert-channel reconstruction**. | Deep stream reassembly (use Wireshark) |
| ✎ | **Writeup notebook** | Every flag MIFTAH finds is logged automatically; add notes and export a ready Markdown writeup. | — |
| ? | **Solving guide** | Step-by-step order for each challenge type, with links into the tool and copyable Kali commands. | — |
| $ | **Kali commands** | Searchable, ready-to-copy commands for the tools that run outside MIFTAH. | — |

Every tool page opens with a green **“Use it when”** box and a red **“Not for”** box, so students are never lost between tools.
The language button in the header switches the whole interface between Arabic (right-to-left) and English.

<p align="center">
<img src="docs/en_decode.png" width="430" alt="Cipher detector"> <img src="docs/ar_image2.png" width="430" alt="Bit planes and LSB">
<img src="docs/en_audio.png" width="430" alt="Audio analyzer"> <img src="docs/en_pcap.png" width="430" alt="Network pcap analyzer">
<img src="docs/en_file.png" width="430" alt="File analyzer"> <img src="docs/en_rsa.png" width="430" alt="RSA solver">
</p>

## Practice files

`sample_challenges/` holds small challenges to try the tool on:

| File | Hidden inside |
|------|---------------|
| `challenge1.png` | a Base64 text chunk, an LSB message and a ZIP after the end of the image |
| `challenge2_cut.png` | the image height was cut (fix it in the image analyzer) |
| `challenge3_broken.dat` | a PNG with a destroyed header (repair it in the file analyzer) |
| `challenge4.jpg` | EXIF description and GPS position |
| `challenge5.gif` | a flag written in one GIF frame (split the frames) |
| `audio_dtmf.wav` | a phone number in DTMF tones |
| `audio_morse.wav` | a flag beeped in Morse |
| `capture.pcap` | a flag, HTTP Basic auth and FTP passwords sent in the clear |

> The substitution solver runs fully offline (hill climbing on a bundled English model). It solves normal English text well; for an unusual or short text, press it again for a new attempt or fine-tune the mapping by hand.

## Run from source (Linux / Kali / macOS)

```bash
git clone https://github.com/kmkholm/miftah-ctf-toolkit.git
cd miftah-ctf-toolkit
sudo apt install python3-pyqt5 python3-numpy     # Kali / Debian
# or: pip install -r requirements.txt
python3 miftah.py
```

Tests: `python3 -m pytest tests -q`

---

<div dir="rtl">

## بالعربية

**مفتاح** عدّة مساعدة لمسابقات CTF من نوع Jeopardy، صُمّمت لطلاب الأمن السيبراني. برنامج واحد يعمل **بدون تثبيت وبدون إنترنت**، وواجهته بالعربية والإنجليزية مع زر للتبديل.

### التحميل والتشغيل
1. نزّل الملف **[`windows/MIFTAH.exe`](windows/MIFTAH.exe)** (زر التحميل في صفحته)، أو من صفحة **[Releases](../../releases/latest)**.
2. اضغط عليه مرتين. لا يحتاج Python ولا أي تثبيت.
3. إذا ظهر تحذير Windows SmartScreen اختر **More info ← Run anyway**.

### متى أستخدم كل أداة؟
- **ابدأ هنا:** اسحب ملف التحدي أو الصق النص، فتأخذك الأداة إلى المكان الصحيح. يمكنك ضبط صيغة علم مسابقتك (مثل `ANU{...}`) ليُبرزها البرنامج بالذهبي في كل مكان.
- **1 · كاشف التشفير:** نص غريب (Base64، hex، Morse، Caesar، Vigenère، XOR، هاش...). زر «فك تلقائي» يجرّب كل شيء ويعرض سلسلة الفك، مع **حل شفرة الإبدال**، **شفرة Beaufort**، **Base64 بأبجدية مخصّصة**، **كسر XOR بمفتاح متكرّر تلقائياً**، و**تحديد نوع الهاش**.
- **2 · محلّل الصور:** صورة فيها علم مخفي: EXIF، نصوص PNG، إصلاح الأبعاد، بيانات بعد نهاية الصورة، طبقات البتات، LSB، **لوحة الألوان، شبكة الألوان ← نص، فصل إطارات GIF، ومقارنة/دمج صورتين بـ XOR**.
- **3 · محلّل الملفات:** ملف مجهول أو تالف: النوع الحقيقي، الملفات المدفونة واستخراجها، ZIP، strings، hex، وإصلاح بداية الملف.
- **4 · RSA والرياضيات:** أرقام n و e و c: يجرّب الهجمات المعروفة تلقائياً.
- **5 · المحوّلات و JWT:** الأنظمة العددية، الترميزات، JWT، الوقت، والهاش، وتحديد نوع الهاش مع أمر hashcat المناسب.
- **6 · محلّل الصوت:** ملف WAV: الطيف الترددي (الكتابة تظهر كصورة)، فك نغمات الهاتف DTMF، وفك مورس من الصوت.
- **7 · تحليل الشبكة:** ملف pcap: ملخص البروتوكولات، طلبات HTTP، استعلامات DNS، كلمات السر المُرسَلة بوضوح، و**وسوم VLAN/QinQ مع إعادة بناء قنوات ICMP الخفية لكل VLAN**.
- **دفتر الحلول:** يسجّل كل علم تجده الأداة تلقائياً، ويصدّر writeup جاهزاً بصيغة Markdown.
- **دليل الحل** و **أوامر Kali:** خطوات مرتبة لكل نوع تحدٍّ، وأوامر جاهزة للنسخ.

كل صفحة تبدأ بمربع أخضر «✔ استخدمه عندما» ومربع أحمر «✘ ليس له» حتى لا يتوه الطالب بين الأدوات.

> حلّال شفرة الإبدال يعمل بدون إنترنت (هيل كلايمبنج على نموذج إنجليزي مدمج). يحل النص الإنجليزي العادي جيداً؛ وإن كان النص قصيراً أو غير معتاد فاضغط الزر مرة أخرى لمحاولة جديدة أو صحّح الخريطة يدوياً.

### على Kali
```bash
sudo apt install python3-pyqt5 python3-numpy
python3 miftah.py
```

**تطوير:** د. محمد توفيق — قسم الأمن السيبراني والحوسبة السحابية، كلية تكنولوجيا المعلومات، جامعة عجلون الوطنية، الأردن.
للاستخدام التعليمي في المسابقات والمختبرات فقط.

</div>

## License

MIT © 2026 Dr. Mohammed Tawfik
