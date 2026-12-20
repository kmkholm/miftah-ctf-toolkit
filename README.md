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
| ★ | **Start here** | You do not know where to begin: drop the file or paste the text and MIFTAH opens the right tool. | — |
| 1 | **Cipher & encoding detector** | Strange text: Base64/32/58/85, hex, binary, Morse, ROT13/47, Caesar, Atbash, Affine, Vigenère (auto-solve), rail fence, Bacon, Brainfuck/Ook!, Braille, XOR, hash identification. Multi-layer auto-decoding shows the chain (e.g. Base64 → Hex). | Files, images, big RSA numbers |
| 2 | **Image analyzer** | PNG/JPG/BMP/GIF steganography: EXIF/GPS, PNG chunks and CRC, wrong PNG height repair, data after the image end, 39 bit/colour planes (like StegSolve), LSB auto-scan and manual extraction (like zsteg). | steghide passwords (use stegseek), QR codes (zbarimg) |
| 3 | **File analyzer** | Unknown or broken files: real type, extension mismatch, entropy chart, flag search (text, UTF-16, Base64, hex, reversed), buried files with carving (like binwalk), ZIP listing and extraction, strings, hex viewer, header repair. | Deep pcap, memory or binary analysis |
| 4 | **RSA & math** | Numbers n, e, c: small factors, Fermat, Pollard rho, Wiener, small exponent, known p/q/d; big-number calculator, CRT and Håstad. | Very large n with no weakness |
| 5 | **Converters & JWT** | Number bases, text encodings, JWT decoding with alg hints, Unix timestamps, hashes. | — |
| ? | **Solving guide** | Step-by-step order for each challenge type, with links into the tool and copyable Kali commands. | — |
| $ | **Kali commands** | Searchable, ready-to-copy commands for the tools that run outside MIFTAH. | — |

Every tool page opens with a green **“Use it when”** box and a red **“Not for”** box, so students are never lost between tools.
The language button in the header switches the whole interface between Arabic (right-to-left) and English.

<p align="center">
<img src="docs/en_decode.png" width="430" alt="Cipher detector"> <img src="docs/ar_image2.png" width="430" alt="Bit planes and LSB">
<img src="docs/en_file.png" width="430" alt="File analyzer"> <img src="docs/en_rsa.png" width="430" alt="RSA solver">
</p>

## Practice files

`sample_challenges/` holds four small challenges to try the tool on:

| File | Hidden inside |
|------|---------------|
| `challenge1.png` | a Base64 text chunk, an LSB message and a ZIP after the end of the image |
| `challenge2_cut.png` | the image height was cut (fix it in the image analyzer) |
| `challenge3_broken.dat` | a PNG with a destroyed header (repair it in the file analyzer) |
| `challenge4.jpg` | EXIF description and GPS position |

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
- **ابدأ هنا:** اسحب ملف التحدي أو الصق النص، فتأخذك الأداة إلى المكان الصحيح.
- **1 · كاشف التشفير:** نص غريب (Base64، hex، Morse، Caesar، Vigenère، XOR، هاش...). زر «فك تلقائي» يجرّب كل شيء ويعرض سلسلة الفك.
- **2 · محلّل الصور:** صورة فيها علم مخفي: EXIF، نصوص PNG، إصلاح الأبعاد، بيانات بعد نهاية الصورة، طبقات البتات، و LSB.
- **3 · محلّل الملفات:** ملف مجهول أو تالف: النوع الحقيقي، الملفات المدفونة واستخراجها، ZIP، strings، hex، وإصلاح بداية الملف.
- **4 · RSA والرياضيات:** أرقام n و e و c: يجرّب الهجمات المعروفة تلقائياً.
- **5 · المحوّلات و JWT:** الأنظمة العددية، الترميزات، JWT، الوقت، والهاش.
- **دليل الحل** و **أوامر Kali:** خطوات مرتبة لكل نوع تحدٍّ، وأوامر جاهزة للنسخ.

كل صفحة تبدأ بمربع أخضر «✔ استخدمه عندما» ومربع أحمر «✘ ليس له» حتى لا يتوه الطالب بين الأدوات.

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
