import random
import time
from datetime import datetime, timedelta

# List of typical scan files to pre-populate database
MOCK_SCANS_BASE = [
    {
        "file_name": "quarterly_budget_confidential.pdf",
        "date": "2026-07-22 11:20:15",
        "file_type": "Documents",
        "file_size": "2.4 MB",
        "status": "Threat",
        "threat_level": "Critical",
        "confidence": "94.2%",
        "sha256": "8f3c2e1a9b8d7c6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e",
        "entropy": 7.98,
        "metadata_status": "Anomalous (Author field contains Base64 encoded payload)",
        "lsb_analysis": "Bit plane 0 shows abnormal statistical distribution in text sections.",
        "noise_analysis": "LSB stego-noise verified in page 3 images.",
        "ai_prediction": "94.2% Probability of Stego-payload (StegoPy-LSB Detector)",
        "recommendation": "CRITICAL: Quarantining file is recommended. Steganographic payload detected. Structural signature mismatch."
    },
    {
        "file_name": "company_logo_v3.png",
        "date": "2026-07-22 09:45:12",
        "file_type": "Images",
        "file_size": "840 KB",
        "status": "Safe",
        "threat_level": "None",
        "confidence": "99.8%",
        "sha256": "3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b",
        "entropy": 4.12,
        "metadata_status": "Clean (Standard EXIF headers matching output device)",
        "lsb_analysis": "Uniform bit plane distribution. No evidence of LSB substitution.",
        "noise_analysis": "Normal sensor noise levels detected.",
        "ai_prediction": "0.2% Stego Probability",
        "recommendation": "SAFE: No hidden information detected. Suitable for distribution."
    },
    {
        "file_name": "leaked_voice_recording.wav",
        "date": "2026-07-21 17:30:44",
        "file_type": "Audio",
        "file_size": "15.6 MB",
        "status": "Threat",
        "threat_level": "High",
        "confidence": "88.7%",
        "sha256": "c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5",
        "entropy": 7.82,
        "metadata_status": "Anomalous (ID3 fields contain padded trailing bytes)",
        "lsb_analysis": "Phase coding steganography detected at frequency bands 2-4 kHz.",
        "noise_analysis": "Elevated noise floor mismatch in high-frequency spectrum.",
        "ai_prediction": "88.7% Probability of Stego-payload (Echo-Hiding Detector)",
        "recommendation": "WARNING: Hidden data detected. Echo-hiding stego-algorithm detected. Possible embedded telemetry."
    },
    {
        "file_name": "system_config_backup.txt",
        "date": "2026-07-21 14:02:11",
        "file_type": "Text",
        "file_size": "14 KB",
        "status": "Suspicious",
        "threat_level": "Medium",
        "confidence": "65.5%",
        "sha256": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b",
        "entropy": 6.85,
        "metadata_status": "Clean (UTF-8 Plain Text)",
        "lsb_analysis": "Zero-width spaces steganography (SNOW algorithm) suspected in blank spaces.",
        "noise_analysis": "N/A for Text File",
        "ai_prediction": "65.5% Probability of Stego-payload (Whitespace Detector)",
        "recommendation": "SUSPICIOUS: Invisible white spaces / zero-width characters detected in text structure. Check line-endings."
    },
    {
        "file_name": "promotional_clip.mp4",
        "date": "2026-07-20 10:11:55",
        "file_type": "Video",
        "file_size": "42.1 MB",
        "status": "Safe",
        "threat_level": "None",
        "confidence": "99.9%",
        "sha256": "f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8",
        "entropy": 5.45,
        "metadata_status": "Clean (Standard H.264 video atom structure)",
        "lsb_analysis": "No anomalies found in motion vector coefficients.",
        "noise_analysis": "Normal quantization parameter variances.",
        "ai_prediction": "0.1% Stego Probability",
        "recommendation": "SAFE: No steganography flags triggered."
    },
    {
        "file_name": "employee_roster_dec2025.xlsx",
        "date": "2026-07-19 16:40:22",
        "file_type": "Documents",
        "file_size": "1.2 MB",
        "status": "Suspicious",
        "threat_level": "Low",
        "confidence": "52.3%",
        "sha256": "e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2",
        "entropy": 6.12,
        "metadata_status": "Anomalous (Contains hidden worksheet marked as 'xl/veryHidden')",
        "lsb_analysis": "N/A for spreadsheet files",
        "noise_analysis": "N/A for spreadsheet files",
        "ai_prediction": "52.3% Probability of Hidden Worksheet Payload",
        "recommendation": "SUSPICious: File contains deep-hidden sheets. Review sheets containing cell formulas pointing to cell references out-of-range."
    }
]

# In-memory database of scans
scans_db = list(MOCK_SCANS_BASE)

# Recent Activity log
activity_log = [
    {"time": "10 min ago", "desc": "Threat detected in quarterly_budget_confidential.pdf", "type": "threat"},
    {"time": "1 hour ago", "desc": "Clean scan completed for company_logo_v3.png", "type": "info"},
    {"time": "3 hours ago", "desc": "Database signatures updated successfully", "type": "system"},
    {"time": "Yesterday", "desc": "Suspicious Whitespace detected in system_config_backup.txt", "type": "warning"},
    {"time": "2 days ago", "desc": "Scan completed: promotional_clip.mp4 (SAFE)", "type": "info"},
]

def get_stats():
    """
    Computes dashboard card metrics.
    """
    total = len(scans_db)
    threats = sum(1 for s in scans_db if s["status"] == "Threat")
    suspicious = sum(1 for s in scans_db if s["status"] == "Suspicious")
    safe = sum(1 for s in scans_db if s["status"] == "Safe")
    
    # Reports generated includes all threat and suspicious scans (which get full report files)
    reports = threats + suspicious
    
    # Simulating scans today
    today_scans = sum(1 for s in scans_db if "2026-07-22" in s["date"])
    
    return {
        "total_scanned": total,
        "threats_detected": threats,
        "reports_generated": reports,
        "today_scans": today_scans,
        "suspicious_detected": suspicious,
        "safe_detected": safe
    }

def get_recent_scans(limit=5):
    """
    Returns recent scans.
    """
    # Sort scans by date descending
    sorted_scans = sorted(scans_db, key=lambda x: x["date"], reverse=True)
    return sorted_scans[:limit]

def add_scan(scan_record):
    """
    Adds a new scan to the database and logs activity.
    """
    scans_db.append(scan_record)
    
    # Log activity
    status = scan_record["status"].lower()
    time_str = "Just now"
    desc = f"Scan completed: {scan_record['file_name']} ({scan_record['status'].upper()})"
    activity_type = "threat" if status == "threat" else ("warning" if status == "suspicious" else "info")
    activity_log.insert(0, {"time": time_str, "desc": desc, "type": activity_type})

def delete_scan(sha256):
    """
    Removes scan from the database.
    """
    global scans_db
    scans_db = [s for s in scans_db if s["sha256"] != sha256]

def generate_random_hash():
    return "".join(random.choices("0123456789abcdef", k=64))

def create_mock_scan(file_name, file_size_str, file_category):
    """
    Generates a full detailed mock results dictionary based on the uploaded file properties.
    """
    # Determine extension and randomize threat profile
    rand_val = random.random()
    if rand_val < 0.35:
        status = "Threat"
        threat_level = random.choice(["High", "Critical"])
        confidence = f"{random.uniform(80.0, 98.9):.1f}%"
    elif rand_val < 0.65:
        status = "Suspicious"
        threat_level = "Medium"
        confidence = f"{random.uniform(50.0, 79.9):.1f}%"
    else:
        status = "Safe"
        threat_level = "None"
        confidence = f"{random.uniform(99.0, 100.0):.1f}%"
        
    date_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sha256_hash = generate_random_hash()
    
    # Specific mock data depending on category and status
    entropy_val = random.uniform(7.2, 7.99) if status != "Safe" else random.uniform(3.1, 5.8)
    
    metadata_status = "Clean"
    lsb_analysis = "Uniform distribution. No steganography indicators."
    noise_analysis = "Standard sensor/quantization noise profile."
    ai_prediction = f"{(100 - float(confidence.replace('%', ''))) if status == 'Safe' else float(confidence.replace('%', '')):.1f}% Steganography Probability"
    recommendation = "SAFE: This file displays clean statistical characteristics and contains no hidden data flags."

    if status == "Threat":
        if file_category == "Images":
            metadata_status = "Warning (Embedded metadata block contains appended raw bytes)"
            lsb_analysis = "Clear anomaly in Red/Green channel LSB planes. Discrete Fourier transform shows patterns."
            noise_analysis = "Signal-to-noise ratio variance deviates by 22% in mid-tones."
            recommendation = "CRITICAL: Isolate file. Extracting and analyzing LSB payload reveals encrypted container signature."
        elif file_category == "Audio":
            metadata_status = "Anomalous (Mismatch in frame headers vs ID3 size)"
            lsb_analysis = "Spread Spectrum stego-payload detected inside audio frequency bands."
            noise_analysis = "Noise-floor profiling shows secondary signals."
            recommendation = "CRITICAL: Audio file contains Spread Spectrum steganography. Possible leakage payload."
        elif file_category == "Video":
            metadata_status = "Anomalous (Coefficients table size differs from standard codec profile)"
            lsb_analysis = "Motion vector stego-algorithms detected across frames 200-450."
            noise_analysis = "High variance in macroblock quantization parameters."
            recommendation = "CRITICAL: Encrypted channel embedded in motion vectors. Restrict document access."
        elif file_category == "Documents":
            metadata_status = "Warning (Trailer contains EOF overlay payload)"
            lsb_analysis = "N/A"
            noise_analysis = "Hidden stream objects detected (JavaScript/Shellcode container)."
            recommendation = "CRITICAL: File contains hidden overlay stream containing dangerous binary code."
        else: # Text
            metadata_status = "Clean"
            lsb_analysis = "Stego-whitespace (SNOW) structures detected. Hidden ASCII data blocks embedded."
            noise_analysis = "N/A"
            recommendation = "CRITICAL: Stego text containing secret ASCII data payload. Clean lines required."

    elif status == "Suspicious":
        metadata_status = "Suspicious (Non-standard metadata field contents)"
        lsb_analysis = "Subtle LSB pattern observed. Statistical models flag potential anomalies."
        noise_analysis = "Noise distribution matches standard compression, but minor peaks present."
        recommendation = "WARNING: Monitor file usage. Minor anomalies detected. AI classifier outputs moderate probability."

    return {
        "file_name": file_name,
        "date": date_str,
        "file_type": file_category,
        "file_size": file_size_str,
        "status": status,
        "threat_level": threat_level,
        "confidence": confidence,
        "sha256": sha256_hash,
        "entropy": round(entropy_val, 2),
        "metadata_status": metadata_status,
        "lsb_analysis": lsb_analysis,
        "noise_analysis": noise_analysis,
        "ai_prediction": ai_prediction,
        "recommendation": recommendation
    }
