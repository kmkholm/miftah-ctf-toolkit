"""Audio forensics for WAV files, using numpy only (no scipy, no playback):
parse PCM/float WAV, build a spectrogram image, decode DTMF phone tones,
and read Morse code from the loudness envelope.

A spectrogram often reveals text or a drawing hidden in the sound.
"""
import struct

import numpy as np

from . import core as C
from .analysis import DTMF_HIGH, DTMF_KEYS, DTMF_LOW, dtmf_from_pair


def read_wav(data):
    """Parse a RIFF/WAVE file. Returns (mono float32 in [-1,1], rate, info dict) or None."""
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    fmt = None
    samples = None
    pos = 12
    while pos + 8 <= len(data):
        cid = data[pos:pos + 4]
        size = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        body = data[pos + 8:pos + 8 + size]
        if cid == b"fmt ":
            audio_fmt, ch, rate, _, _, bits = struct.unpack("<HHIIHH", body[:16])
            fmt = dict(fmt=audio_fmt, ch=ch, rate=rate, bits=bits)
        elif cid == b"data" and fmt:
            samples = body
            break
        pos += 8 + size + (size & 1)
    if not fmt or samples is None:
        return None
    bits, ch, af = fmt["bits"], fmt["ch"], fmt["fmt"]
    if af == 3 and bits == 32:
        a = np.frombuffer(samples, dtype="<f4").astype(np.float32)
    elif bits == 8:
        a = (np.frombuffer(samples, dtype=np.uint8).astype(np.float32) - 128) / 128.0
    elif bits == 16:
        a = np.frombuffer(samples, dtype="<i2").astype(np.float32) / 32768.0
    elif bits == 24:
        raw = np.frombuffer(samples, dtype=np.uint8)
        n = len(raw) // 3
        raw = raw[:n * 3].reshape(n, 3).astype(np.int32)
        v = raw[:, 0] | (raw[:, 1] << 8) | (raw[:, 2] << 16)
        v = np.where(v & 0x800000, v - (1 << 24), v)
        a = v.astype(np.float32) / 8388608.0
    elif bits == 32:
        a = np.frombuffer(samples, dtype="<i4").astype(np.float32) / 2147483648.0
    else:
        return None
    if ch > 1:
        a = a[:len(a) // ch * ch].reshape(-1, ch).mean(axis=1)
    info = {"rate": fmt["rate"], "channels": ch, "bits": bits,
            "codec": "float" if af == 3 else "PCM", "samples": len(a),
            "seconds": len(a) / fmt["rate"] if fmt["rate"] else 0}
    return a, fmt["rate"], info


def spectrogram(samples, rate, win=1024, hop=256, max_cols=1400):
    """Return (img uint8 HxW, max_freq_hz). Brighter = louder. Low freq at the bottom."""
    if len(samples) < win:
        samples = np.pad(samples, (0, win - len(samples)))
    n_cols = 1 + (len(samples) - win) // hop
    if n_cols > max_cols:
        hop = max(1, (len(samples) - win) // max_cols)
        n_cols = 1 + (len(samples) - win) // hop
    window = np.hanning(win).astype(np.float32)
    cols = []
    for i in range(n_cols):
        seg = samples[i * hop:i * hop + win] * window
        mag = np.abs(np.fft.rfft(seg))
        cols.append(mag)
    spec = np.array(cols).T  # freq x time
    spec = np.log1p(spec)
    if spec.max() > 0:
        spec /= spec.max()
    img = (spec * 255).astype(np.uint8)
    img = np.flipud(img)  # low frequency at the bottom
    return img, rate / 2


def _goertzel(seg, rate, freq):
    n = len(seg)
    k = int(0.5 + n * freq / rate)
    w = 2 * np.pi * k / n
    cw = 2 * np.cos(w)
    s1 = s2 = 0.0
    for x in seg:
        s0 = x + cw * s1 - s2
        s2, s1 = s1, s0
    return s1 * s1 + s2 * s2 - cw * s1 * s2


def detect_dtmf(samples, rate):
    """Segment by energy and decode DTMF digits. Returns the digit string."""
    frame = max(1, rate // 100)  # 10 ms energy frames
    n = len(samples) // frame
    energy = np.array([np.abs(samples[i * frame:(i + 1) * frame]).mean() for i in range(n)])
    if energy.max() == 0:
        return ""
    thr = energy.max() * 0.18
    on = energy > thr
    out = []
    i = 0
    while i < n:
        if on[i]:
            j = i
            while j < n and on[j]:
                j += 1
            if (j - i) * frame >= rate * 0.03:  # at least 30 ms tone
                seg = samples[i * frame:j * frame]
                lo = DTMF_LOW[int(np.argmax([_goertzel(seg, rate, f) for f in DTMF_LOW]))]
                hi = DTMF_HIGH[int(np.argmax([_goertzel(seg, rate, f) for f in DTMF_HIGH]))]
                d = dtmf_from_pair(lo, hi)
                if d:
                    out.append(d)
            i = j
        else:
            i += 1
    return "".join(out)


def morse_from_audio(samples, rate):
    """Read Morse from the loudness envelope. Returns (dot/dash string, decoded text)."""
    frame = max(1, rate // 200)  # 5 ms
    n = len(samples) // frame
    env = np.array([np.abs(samples[i * frame:(i + 1) * frame]).max() for i in range(n)])
    if env.max() == 0:
        return "", ""
    on = env > env.max() * 0.25
    runs = []
    i = 0
    while i < n:
        j = i
        while j < n and on[j] == on[i]:
            j += 1
        runs.append((bool(on[i]), (j - i) * frame))
        i = j
    from .analysis import morse_from_durations
    code = morse_from_durations(runs)
    text = C.from_morse(code) if code else ""
    return code, text
