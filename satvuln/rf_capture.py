"""Passive receive-only (RX) RF/SDR capture, LNB IF calculator, and pure-Python FFT spectrum engine.

Strictly RECEIVE-ONLY: zero transmit (TX), jamming, spoofing, or decryption bypass capabilities.
Supports:
  - Offline IQ files (.cu8, .cs8, .cs16, .cf32, .iq)
  - Live RTL-SDR USB receiver via `rtl_sdr` CLI (RX-only, bounded duration)
  - Passive `rtl_tcp` network receiver stream (user-specified host:port, bounded read)
  - Clearly labeled synthetic demo signal mode for offline UI/sales demonstrations

No external dependencies required (implements Cooley-Tukey radix-2 FFT in pure Python).
"""

from __future__ import annotations

import cmath
import math
import random
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Standard satellite band & Dish LNB presets (receive-only frequencies).
BAND_PRESETS: List[Dict[str, Any]] = [
    {
        "id": "vhf_apt",
        "name": "VHF Weather / APT & CubeSat",
        "rf_freq_mhz": 137.50,
        "lnb_lo_mhz": 0.0,
        "sample_rate_hz": 2048000,
        "notes": "Direct antenna RX (no LNB downconversion). Common NOAA/METEOR/VHF beacons.",
    },
    {
        "id": "uhf_cubesat",
        "name": "UHF CubeSat / Telemetry Band",
        "rf_freq_mhz": 436.50,
        "lnb_lo_mhz": 0.0,
        "sample_rate_hz": 2048000,
        "notes": "Direct Yagi/helical/dish RX. 70cm amateur & university CubeSat telemetry.",
    },
    {
        "id": "lband_satcom",
        "name": "L-Band (GNSS / Inmarsat / HRPT)",
        "rf_freq_mhz": 1545.00,
        "lnb_lo_mhz": 0.0,
        "sample_rate_hz": 2400000,
        "notes": "Direct L-Band patch/dish feed RX (SDR must tune up to 1.7 GHz).",
    },
    {
        "id": "sband_ttc",
        "name": "S-Band TT&C Downlink",
        "rf_freq_mhz": 2245.00,
        "lnb_lo_mhz": 0.0,
        "sample_rate_hz": 2400000,
        "notes": "Authorized ground-station S-Band telemetry reception (direct or S-band converter).",
    },
    {
        "id": "cband_dish",
        "name": "C-Band Dish (5150 MHz LO LNB)",
        "rf_freq_mhz": 3950.00,
        "lnb_lo_mhz": 5150.0,
        "sample_rate_hz": 2400000,
        "notes": "Classic C-Band LNB downconversion: IF = |LO - RF| = 1200.0 MHz.",
    },
    {
        "id": "xband_eo",
        "name": "X-Band Earth Observation (7300 MHz LO)",
        "rf_freq_mhz": 8200.00,
        "lnb_lo_mhz": 7300.0,
        "sample_rate_hz": 2400000,
        "notes": "Typical X-Band dish downconverter: IF = 900.0 MHz.",
    },
    {
        "id": "kuband_low",
        "name": "Ku-Band Dish Low (Universal 9750 MHz LO)",
        "rf_freq_mhz": 11200.00,
        "lnb_lo_mhz": 9750.0,
        "sample_rate_hz": 2400000,
        "notes": "Standard Universal Ku-Band LNB low band (10.7–11.7 GHz): IF = 1450.0 MHz.",
    },
    {
        "id": "kuband_high",
        "name": "Ku-Band Dish High (Universal 10600 MHz LO)",
        "rf_freq_mhz": 12050.00,
        "lnb_lo_mhz": 10600.0,
        "sample_rate_hz": 2400000,
        "notes": "Standard Universal Ku-Band LNB high band (11.7–12.75 GHz): IF = 1450.0 MHz.",
    },
    {
        "id": "kaband_dish",
        "name": "Ka-Band Dish (21200 MHz LO LNB)",
        "rf_freq_mhz": 22500.00,
        "lnb_lo_mhz": 21200.0,
        "sample_rate_hz": 2400000,
        "notes": "Ka-Band LNB downconversion example: IF = 1300.0 MHz.",
    },
]

SDR_TOOLS = (
    ("rtl_sdr", "RTL-SDR CLI (RX Capture)", "https://github.com/osmocom/rtl-sdr", "brew install librtlsdr"),
    ("rtl_power", "RTL-SDR Wideband Sweep", "https://github.com/osmocom/rtl-sdr", "brew install librtlsdr"),
    ("rtl_tcp", "RTL-SDR TCP Stream Server", "https://github.com/osmocom/rtl-sdr", "brew install librtlsdr"),
    ("SoapySDRUtil", "SoapySDR (HackRF/USRP/SDRplay/Airspy)", "https://github.com/pothosware/SoapySDR", "brew install soapysdr"),
    ("hackrf_info", "HackRF Hardware Probe", "https://github.com/greatscottgadgets/hackrf", "brew install hackrf"),
    ("airspy_info", "Airspy Hardware Probe", "https://github.com/airspy/airspyone_host", "brew install airspy"),
    ("gr_satellites", "GNU Radio gr-satellites Decoder", "https://github.com/daniestevez/gr-satellites", "pip install gr-satellites"),
)


def compute_if_frequency_mhz(rf_freq_mhz: float, lnb_lo_mhz: float) -> float:
    """Compute SDR tuner Intermediate Frequency (IF) from satellite RF and dish LNB LO."""
    if lnb_lo_mhz <= 0:
        return round(rf_freq_mhz, 6)
    return round(abs(rf_freq_mhz - lnb_lo_mhz), 6)


def detect_sdr_hardware(probe: bool = True) -> Dict[str, Any]:
    """Safely detect installed SDR drivers/utilities and connected RX-capable hardware."""
    tools = []
    for binary, label, repo, install_hint in SDR_TOOLS:
        path = shutil.which(binary)
        tools.append(
            {
                "binary": binary,
                "label": label,
                "installed": bool(path),
                "path": path or "",
                "repo": repo,
                "install_hint": install_hint,
            }
        )

    devices: List[str] = []
    # Safe non-destructive hardware probe if SoapySDRUtil or hackrf_info exists
    soapy = shutil.which("SoapySDRUtil")
    if probe and soapy:
        try:
            proc = subprocess.run([soapy, "--find"], capture_output=True, text=True, timeout=4, shell=False, check=False)
            for line in (proc.stdout or "").splitlines():
                if "driver =" in line or "label =" in line:
                    devices.append(line.strip())
        except (OSError, subprocess.TimeoutExpired):
            pass

    hackrf = shutil.which("hackrf_info")
    if probe and hackrf:
        try:
            proc = subprocess.run([hackrf], capture_output=True, text=True, timeout=3, shell=False, check=False)
            if proc.returncode == 0 and "Board ID" in (proc.stdout or ""):
                devices.append("HackRF receiver detected (RX-only mode enforced)")
        except (OSError, subprocess.TimeoutExpired):
            pass

    return {
        "tools": tools,
        "installed_count": sum(1 for t in tools if t["installed"]),
        "detected_devices": devices,
        "rx_only_enforced": True,
    }


def _fft_radix2(samples: List[complex]) -> List[complex]:
    """Iterative Cooley-Tukey radix-2 FFT (pure Python, power-of-two length)."""
    n = len(samples)
    if n <= 1:
        return samples
    # Bit-reversal permutation
    arr = list(samples)
    j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit:
            j ^= bit
            bit >>= 1
        j ^= bit
        if i < j:
            arr[i], arr[j] = arr[j], arr[i]

    size = 2
    while size <= n:
        half = size >> 1
        step = -2j * math.pi / size
        w_m = cmath.exp(step)
        for start in range(0, n, size):
            w = 1 + 0j
            for k in range(half):
                u = arr[start + k]
                v = w * arr[start + k + half]
                arr[start + k] = u + v
                arr[start + k + half] = u - v
                w *= w_m
        size <<= 1
    return arr


def decode_iq_bytes(raw: bytes, fmt: str = "cu8", max_samples: int = 8192) -> List[complex]:
    """Decode raw IQ bytes into normalized complex samples in [-1, 1]."""
    fmt_low = fmt.lower().strip()
    samples: List[complex] = []
    if fmt_low == "cu8":  # RTL-SDR unsigned 8-bit I/Q
        count = min(len(raw) // 2, max_samples)
        for idx in range(0, count * 2, 2):
            i_val = (raw[idx] - 127.5) / 127.5
            q_val = (raw[idx + 1] - 127.5) / 127.5
            samples.append(complex(i_val, q_val))
    elif fmt_low == "cs8":  # HackRF signed 8-bit I/Q
        count = min(len(raw) // 2, max_samples)
        for i_val, q_val in struct.iter_unpack("bb", raw[: count * 2]):
            samples.append(complex(i_val / 128.0, q_val / 128.0))
    elif fmt_low == "cs16":  # Signed 16-bit LE I/Q
        count = min(len(raw) // 4, max_samples)
        for i_val, q_val in struct.iter_unpack("<hh", raw[: count * 4]):
            samples.append(complex(i_val / 32768.0, q_val / 32768.0))
    elif fmt_low == "cf32":  # GNU Radio complex float32 LE
        count = min(len(raw) // 8, max_samples)
        for i_val, q_val in struct.iter_unpack("<ff", raw[: count * 8]):
            samples.append(complex(i_val, q_val))
    else:
        raise ValueError(f"Unsupported IQ format '{fmt}'. Use cu8, cs8, cs16, or cf32.")
    return samples


def compute_psd_spectrum(
    samples: List[complex],
    center_rf_mhz: float,
    sample_rate_hz: float,
    fft_size: int = 512,
) -> Dict[str, Any]:
    """Compute averaged Hann-windowed Power Spectral Density (dBFS) and detect carrier peaks."""
    if fft_size & (fft_size - 1) != 0 or fft_size < 64:
        fft_size = 512
    if len(samples) < fft_size:
        samples = samples + [0j] * (fft_size - len(samples))

    window = [0.5 * (1.0 - math.cos(2.0 * math.pi * n / (fft_size - 1))) for n in range(fft_size)]
    win_gain = sum(window) / fft_size

    segments = max(1, min(8, len(samples) // fft_size))
    accum = [0.0] * fft_size

    for seg in range(segments):
        chunk = samples[seg * fft_size : (seg + 1) * fft_size]
        # Remove DC offset common in zero-IF SDR receivers
        mean_c = sum(chunk) / fft_size
        windowed = [(chunk[i] - mean_c) * window[i] for i in range(fft_size)]
        spec = _fft_radix2(windowed)
        # fftshift so center frequency sits in the middle bin
        half = fft_size // 2
        shifted = spec[half:] + spec[:half]
        for idx, val in enumerate(shifted):
            mag = abs(val) / (fft_size * win_gain)
            accum[idx] += (mag * mag)

    psd_db: List[float] = []
    freqs_mhz: List[float] = []
    sr_mhz = sample_rate_hz / 1_000_000.0
    for idx in range(fft_size):
        avg_pow = accum[idx] / segments
        db = 10.0 * math.log10(max(avg_pow, 1e-12))
        psd_db.append(round(db, 2))
        freq = center_rf_mhz + ((idx / fft_size) - 0.5) * sr_mhz
        freqs_mhz.append(round(freq, 5))

    sorted_db = sorted(psd_db)
    noise_floor = sorted_db[int(len(sorted_db) * 0.35)]
    max_power = max(psd_db)
    max_idx = psd_db.index(max_power)
    snr_db = round(max_power - noise_floor, 2)

    # Identify distinct local carrier peaks above noise floor + 8 dB
    peaks: List[Dict[str, Any]] = []
    threshold = noise_floor + 8.0
    min_sep = max(4, fft_size // 64)
    candidates: List[Tuple[float, int]] = []
    for i in range(2, fft_size - 2):
        val = psd_db[i]
        if val >= threshold and val >= psd_db[i - 1] and val >= psd_db[i + 1]:
            candidates.append((val, i))
    candidates.sort(reverse=True)

    chosen_indices: List[int] = []
    for val, idx in candidates:
        if any(abs(idx - c) < min_sep for c in chosen_indices):
            continue
        chosen_indices.append(idx)
        # Estimate rough 6 dB occupied bandwidth around peak
        bw_bins = 1
        left = idx - 1
        while left >= 0 and psd_db[left] >= val - 6.0:
            bw_bins += 1
            left -= 1
        right = idx + 1
        while right < fft_size and psd_db[right] >= val - 6.0:
            bw_bins += 1
            right += 1
        bw_khz = round((bw_bins * sample_rate_hz / fft_size) / 1000.0, 2)
        peaks.append(
            {
                "freq_mhz": freqs_mhz[idx],
                "offset_khz": round((freqs_mhz[idx] - center_rf_mhz) * 1000.0, 2),
                "power_dbfs": val,
                "snr_db": round(val - noise_floor, 2),
                "est_bw_khz": bw_khz,
            }
        )
        if len(peaks) >= 12:
            break

    # RF security / anomaly heuristics
    anomalies: List[Dict[str, str]] = []
    if noise_floor > -32.0:
        anomalies.append(
            {
                "severity": "HIGH",
                "title": "Elevated Wideband Noise Floor Detected",
                "detail": (
                    f"Estimated noise floor is {noise_floor:.1f} dBFS. Possible receiver saturation, "
                    "local RF interference, LNB gain overload, or broadband jamming condition."
                ),
            }
        )
    wide_peaks = [p for p in peaks if p["est_bw_khz"] >= 180.0 and p["snr_db"] >= 14.0]
    if wide_peaks:
        anomalies.append(
            {
                "severity": "MEDIUM",
                "title": "Wideband High-SNR Carrier Observed",
                "detail": (
                    f"Carrier at {wide_peaks[0]['freq_mhz']:.4f} MHz (~{wide_peaks[0]['est_bw_khz']} kHz BW, "
                    f"{wide_peaks[0]['snr_db']} dB SNR). Verify authorized transponder schedule and SDLS/TRANSEC protection."
                ),
            }
        )
    if len(peaks) >= 6:
        anomalies.append(
            {
                "severity": "INFO",
                "title": f"Dense Spectral Activity ({len(peaks)} Carrier Peaks)",
                "detail": "Multiple simultaneous carriers detected in passband. Verify dish pointing, LNB LO lock, and adjacent-channel spacing.",
            }
        )

    return {
        "center_rf_mhz": center_rf_mhz,
        "sample_rate_hz": sample_rate_hz,
        "fft_size": fft_size,
        "noise_floor_dbfs": round(noise_floor, 2),
        "peak_power_dbfs": round(max_power, 2),
        "peak_freq_mhz": freqs_mhz[max_idx],
        "peak_snr_db": snr_db,
        "freqs_mhz": freqs_mhz,
        "psd_dbfs": psd_db,
        "peaks": peaks,
        "anomalies": anomalies,
    }


def generate_demo_iq_samples(
    sample_rate_hz: float = 2_048_000,
    num_samples: int = 4096,
    seed: Optional[int] = None,
) -> List[complex]:
    """Generate clearly-labeled synthetic satellite downlink IQ samples for offline demos."""
    rng = random.Random(seed)
    samples: List[complex] = []
    # Simulated carriers: main telemetry beacon, narrow CW beacon, wideband downlink + subtle drift
    tones = [
        (0.0, 0.22, 0.0),          # Center carrier
        (240_000.0, 0.42, 0.0),    # Main telemetry carrier
        (-360_000.0, 0.19, 0.0),   # Narrow beacon
        (610_000.0, 0.14, 0.0),    # Secondary payload channel
    ]
    for n in range(num_samples):
        t = n / sample_rate_hz
        val = complex(rng.gauss(0.0, 0.035), rng.gauss(0.0, 0.035))
        for freq_hz, amp, phase in tones:
            val += amp * cmath.exp(2j * math.pi * freq_hz * t + 1j * phase)
        # Small AM-modulated sidebands around +240 kHz to mimic realistic satellite data modulation
        mod = 0.09 * math.sin(2.0 * math.pi * 24_000.0 * t)
        val += mod * cmath.exp(2j * math.pi * 240_000.0 * t)
        samples.append(val)
    return samples


def _save_cu8(samples: List[complex], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    buf = bytearray()
    for s in samples:
        i_b = max(0, min(255, int(round(s.real * 127.5 + 127.5))))
        q_b = max(0, min(255, int(round(s.imag * 127.5 + 127.5))))
        buf.append(i_b)
        buf.append(q_b)
    output_path.write_bytes(bytes(buf))


def capture_and_analyze(
    source: str = "demo",
    rf_freq_mhz: float = 436.50,
    lnb_lo_mhz: float = 0.0,
    sample_rate_hz: int = 2_048_000,
    gain_db: float = 32.0,
    iq_file: Optional[str] = None,
    iq_format: str = "cu8",
    rtl_tcp_host: str = "127.0.0.1",
    rtl_tcp_port: int = 1234,
    fft_size: int = 512,
    save_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run passive RX-only RF capture and FFT spectrum analysis.

    Returns a complete JSON-serializable report dict with spectrum, peaks, anomalies, and metadata.
    """
    if fft_size not in (64, 128, 256, 512, 1024, 2048, 4096, 8192):
        raise ValueError("Choose a power of two from 64 to 8192 for FFT size.")
    if not (0 < rf_freq_mhz <= 1000000 and 0 <= lnb_lo_mhz <= 1000000
            and 1 <= sample_rate_hz <= 1000000000 and -200 <= gain_db <= 200):
        raise ValueError("Check RF frequency, oscillator, sample rate and gain.")
    src = source.strip().lower()
    if_freq_mhz = compute_if_frequency_mhz(rf_freq_mhz, lnb_lo_mhz)
    if_freq_hz = int(round(if_freq_mhz * 1_000_000))
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    num_samples = max(fft_size * 4, 4096)
    saved_path = ""
    mode_label = ""
    samples: List[complex] = []

    if src == "demo":
        mode_label = "SYNTHETIC DEMO SIGNAL (No Physical Dish Required)"
        samples = generate_demo_iq_samples(sample_rate_hz=float(sample_rate_hz), num_samples=num_samples)
    elif src == "file":
        if not iq_file:
            raise ValueError("iq_file path is required when source='file'.")
        fpath = Path(iq_file)
        if not fpath.is_file():
            raise FileNotFoundError(f"IQ file not found: {iq_file}")
        # Only the prefix used by the FFT is needed, even for large recordings.
        width = {"cu8": 2, "cs8": 2, "cs16": 4, "cf32": 8}.get(iq_format.strip().lower())
        if not width:
            raise ValueError("Unsupported IQ format.")
        with fpath.open("rb") as stream:
            raw = stream.read(width * max(num_samples, 8192))
        if len(raw) < width:
            raise ValueError("No complete IQ sample in file.")
        samples = decode_iq_bytes(raw, fmt=iq_format, max_samples=max(num_samples, 8192))
        if not all(math.isfinite(s.real) and math.isfinite(s.imag) for s in samples):
            raise ValueError("IQ data includes non-finite samples.")
        mode_label = f"OFFLINE IQ FILE ({fpath.name}, {iq_format})"
    elif src == "rtl_sdr":
        rtl_bin = shutil.which("rtl_sdr")
        if not rtl_bin:
            raise RuntimeError("`rtl_sdr` CLI not installed. Install with `brew install librtlsdr` (or use demo/file mode).")
        out_dir = save_dir or Path("captures")
        out_dir.mkdir(parents=True, exist_ok=True)
        out_file = out_dir / f"rx_{int(time.time())}_{int(if_freq_mhz)}mhz.cu8"
        # Strictly receive-only, bounded sample count (fast single snapshot)
        proc = subprocess.run(
            [
                rtl_bin,
                "-f",
                str(if_freq_hz),
                "-s",
                str(int(sample_rate_hz)),
                "-g",
                str(gain_db),
                "-n",
                str(num_samples * 2),
                str(out_file),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
            check=False,
        )
        if proc.returncode != 0 or not out_file.is_file():
            err = (proc.stderr or proc.stdout or "Failed to read from RTL-SDR device.").strip()
            raise RuntimeError(f"RTL-SDR RX capture failed: {err[:240]}")
        samples = decode_iq_bytes(out_file.read_bytes(), fmt="cu8", max_samples=num_samples)
        saved_path = str(out_file)
        mode_label = "LIVE RTL-SDR HARDWARE (RX-Only)"
    elif src == "rtl_tcp":
        # Passive RX socket read from an authorized rtl_tcp server (12-byte dongle header + cu8 stream)
        with socket.create_connection((rtl_tcp_host, int(rtl_tcp_port)), timeout=4.0) as sock:
            sock.settimeout(4.0)
            header = sock.recv(12)
            if not header.startswith(b"RTL0"):
                raise RuntimeError("Target did not return a valid RTL0 passive rtl_tcp header.")
            # Send read-only tuner frequency (0x01) and sample rate (0x02) commands
            sock.sendall(struct.pack(">BI", 0x01, if_freq_hz))
            sock.sendall(struct.pack(">BI", 0x02, int(sample_rate_hz)))
            needed = num_samples * 2
            chunks = bytearray()
            while len(chunks) < needed:
                part = sock.recv(min(16384, needed - len(chunks)))
                if not part:
                    break
                chunks.extend(part)
        if len(chunks) < fft_size * 2:
            raise RuntimeError("Insufficient IQ samples received from rtl_tcp stream.")
        samples = decode_iq_bytes(bytes(chunks), fmt="cu8", max_samples=num_samples)
        mode_label = f"LIVE PASSIVE rtl_tcp ({rtl_tcp_host}:{rtl_tcp_port})"
    else:
        raise ValueError(f"Unsupported capture source '{source}'. Choose demo, file, rtl_sdr, or rtl_tcp.")

    if save_dir and not saved_path and src == "demo":
        save_dir.mkdir(parents=True, exist_ok=True)
        out_file = save_dir / f"demo_{int(time.time())}_{int(rf_freq_mhz)}mhz.cu8"
        _save_cu8(samples, out_file)
        saved_path = str(out_file)

    analysis = compute_psd_spectrum(
        samples=samples,
        center_rf_mhz=rf_freq_mhz,
        sample_rate_hz=float(sample_rate_hz),
        fft_size=fft_size,
    )
    analysis.update(
        {
            "timestamp_utc": timestamp,
            "source": src,
            "mode_label": mode_label,
            "rx_only": True,
            "lnb_lo_mhz": lnb_lo_mhz,
            "if_freq_mhz": if_freq_mhz,
            "gain_db": gain_db,
            "samples_analyzed": len(samples),
            "saved_iq_path": saved_path,
        }
    )
    return analysis
