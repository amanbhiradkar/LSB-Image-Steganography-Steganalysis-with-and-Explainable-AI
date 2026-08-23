import math
from pathlib import Path

import librosa
import numpy as np
import soundfile as sf


SUPPORTED_AUDIO_EXTENSIONS = {".wav", ".mp3", ".flac"}


def load_audio(file_path):
    """Load an audio file and return the audio data and sample rate."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Path is not a file: {path}")

    extension = path.suffix.lower()
    if extension not in SUPPORTED_AUDIO_EXTENSIONS:
        raise ValueError(
            f"Unsupported audio format: {extension}. Supported formats: {sorted(SUPPORTED_AUDIO_EXTENSIONS)}"
        )

    audio_data, sample_rate = librosa.load(str(path), sr=None, mono=False)
    if audio_data is None or sample_rate is None:
        raise ValueError(f"Unable to decode audio file: {path}")

    return audio_data, sample_rate


def extract_audio_metadata(audio_data, sample_rate, file_path):
    """Extract basic metadata from an audio file."""
    path = Path(file_path)
    info = sf.info(str(path))
    audio_array = np.asarray(audio_data)

    if audio_array.ndim == 1:
        channel_count = 1
    else:
        channel_count = audio_array.shape[0] if audio_array.ndim > 1 else 1

    total_samples = int(audio_array.size)
    duration_seconds = round(total_samples / max(int(sample_rate), 1), 6) if sample_rate else 0.0

    return {
        "file_name": path.name,
        "format": info.format,
        "sample_rate": int(sample_rate),
        "channels": int(channel_count),
        "number_of_samples": total_samples,
        "duration_seconds": duration_seconds,
        "subtype": info.subtype,
    }


def waveform_analysis(audio_data):
    """Compute basic waveform statistics for the audio signal."""
    if audio_data is None:
        raise ValueError("Audio data is empty")

    audio_array = np.asarray(audio_data)
    if audio_array.ndim == 1:
        audio_array = audio_array.reshape(-1, 1)

    if audio_array.size == 0:
        return {
            "min_amplitude": 0.0,
            "max_amplitude": 0.0,
            "mean_amplitude": 0.0,
            "rms_energy": 0.0,
        }

    amplitudes = audio_array.astype(np.float64)
    squared_mean = float(np.mean(amplitudes ** 2))

    return {
        "min_amplitude": float(np.min(amplitudes)),
        "max_amplitude": float(np.max(amplitudes)),
        "mean_amplitude": float(np.mean(amplitudes)),
        "rms_energy": round(math.sqrt(squared_mean), 6),
    }


def frequency_analysis(audio_data, sample_rate):
    """Compute a basic FFT-based spectrum summary for the audio signal."""
    if audio_data is None:
        raise ValueError("Audio data is empty")

    audio_array = np.asarray(audio_data)
    if audio_array.ndim > 1:
        audio_array = np.mean(audio_array, axis=0)

    if audio_array.size == 0:
        return {
            "dominant_frequency_hz": 0.0,
            "average_spectrum_magnitude": 0.0,
        }

    spectrum = np.fft.rfft(audio_array)
    magnitudes = np.abs(spectrum)
    dominant_frequency = float(np.argmax(magnitudes) * (sample_rate / len(audio_array))) if len(audio_array) else 0.0
    average_magnitude = float(np.mean(magnitudes)) if magnitudes.size else 0.0

    return {
        "dominant_frequency_hz": round(dominant_frequency, 2),
        "average_spectrum_magnitude": round(average_magnitude, 6),
    }


def lsb_analysis(audio_data):
    """Inspect the least significant bits of quantized audio samples for simple statistics."""
    if audio_data is None:
        raise ValueError("Audio data is empty")

    audio_array = np.asarray(audio_data)
    if audio_array.ndim > 1:
        audio_array = np.mean(audio_array, axis=0)

    quantized = np.rint(audio_array * 32767).astype(np.int16)
    total_bits = int(quantized.size)
    if total_bits == 0:
        return {
            "lsb_zero_percentage": 0.0,
            "lsb_one_percentage": 0.0,
            "lsb_entropy": 0.0,
        }

    lsb_values = (quantized & 1).astype(np.uint8)
    zero_count = int(np.count_nonzero(lsb_values == 0))
    one_count = int(np.count_nonzero(lsb_values == 1))
    zero_percentage = round((zero_count / total_bits) * 100.0, 4)
    one_percentage = round((one_count / total_bits) * 100.0, 4)

    p_zero = zero_count / total_bits
    p_one = one_count / total_bits
    entropy = 0.0
    if p_zero > 0:
        entropy -= p_zero * math.log2(p_zero)
    if p_one > 0:
        entropy -= p_one * math.log2(p_one)

    return {
        "lsb_zero_percentage": zero_percentage,
        "lsb_one_percentage": one_percentage,
        "lsb_entropy": round(entropy, 6),
    }


def analyze_audio(file_path):
    """Run the audio analysis workflow and return a structured steganography screening result."""
    try:
        audio_data, sample_rate = load_audio(file_path)
        metadata = extract_audio_metadata(audio_data, sample_rate, file_path)
        waveform_metrics = waveform_analysis(audio_data)
        frequency_metrics = frequency_analysis(audio_data, sample_rate)
        lsb_metrics = lsb_analysis(audio_data)

        balance_component = max(0.0, 1.0 - abs(lsb_metrics["lsb_zero_percentage"] - lsb_metrics["lsb_one_percentage"]) / 100.0) * 35.0
        entropy_component = min(35.0, lsb_metrics["lsb_entropy"] * 10.0)
        spectrum_component = min(30.0, frequency_metrics["average_spectrum_magnitude"] / 1000.0)

        confidence = round(min(100.0, balance_component + entropy_component + spectrum_component), 2)
        steganography_detected = confidence >= 65.0

        message = (
            "Possible steganographic modification detected."
            if steganography_detected
            else "No obvious steganographic artifacts detected."
        )

        return {
            "steganography_detected": steganography_detected,
            "confidence": confidence,
            "analysis": {
                "duration_seconds": metadata["duration_seconds"],
                "sample_rate": metadata["sample_rate"],
                "channels": metadata["channels"],
                "number_of_samples": metadata["number_of_samples"],
                "audio_format": metadata["format"],
                "min_amplitude": waveform_metrics["min_amplitude"],
                "max_amplitude": waveform_metrics["max_amplitude"],
                "mean_amplitude": waveform_metrics["mean_amplitude"],
                "rms_energy": waveform_metrics["rms_energy"],
                "dominant_frequency_hz": frequency_metrics["dominant_frequency_hz"],
                "average_spectrum_magnitude": frequency_metrics["average_spectrum_magnitude"],
                "lsb_zero_percentage": lsb_metrics["lsb_zero_percentage"],
                "lsb_one_percentage": lsb_metrics["lsb_one_percentage"],
                "lsb_entropy": lsb_metrics["lsb_entropy"],
            },
            "message": message,
        }
    except Exception as exc:
        return {
            "steganography_detected": False,
            "confidence": 0.0,
            "analysis": {
                "duration_seconds": 0.0,
                "sample_rate": 0,
                "channels": 0,
                "number_of_samples": 0,
                "audio_format": None,
                "min_amplitude": 0.0,
                "max_amplitude": 0.0,
                "mean_amplitude": 0.0,
                "rms_energy": 0.0,
                "dominant_frequency_hz": 0.0,
                "average_spectrum_magnitude": 0.0,
                "lsb_zero_percentage": 0.0,
                "lsb_one_percentage": 0.0,
                "lsb_entropy": 0.0,
            },
            "message": f"Audio analysis failed: {exc}",
        }
