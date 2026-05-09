#!/usr/bin/env python3
"""
=============================================================================
  FileRescue Pro - Advanced Deleted File Recovery Tool for Windows 11
  Version: 2.0.0
  Requires: Administrator privileges (for raw disk access)
  Platform: Windows 10/11 (NTFS volumes only)
=============================================================================

  Scan Modes:
  1. MFT Scan     - Reads Master File Table for deleted entries
  2. Deep Scan    - File carving: scans unallocated space for file signatures
  3. Recycle Bin  - Parses $Recycle.Bin metadata for recently trashed files
  4. USN Journal  - Reads the NTFS Change Journal for delete events

  Advanced Features:
  - Hex preview panel with ASCII view
  - File signature verification
  - Export results to CSV
  - Advanced filters (date, size, type, source, confidence)
  - Preserve original folder structure on recovery
  - MD5 integrity check on recovered files
  - Scan progress with ETA
=============================================================================
"""

import ctypes
import ctypes.wintypes as wintypes
import struct
import os
import sys
import threading
import time
import hashlib
import csv
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from datetime import datetime, timedelta
from collections import defaultdict
import logging

# ── Logging Setup ──────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger("FileRescue")

# ── Windows API Constants ──────────────────────────────────────────────────
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FILE_FLAG_NO_BUFFERING = 0x20000000
FILE_FLAG_RANDOM_ACCESS = 0x10000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
FILE_BEGIN = 0

FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064
FSCTL_ENUM_USN_DATA = 0x000900B3
FSCTL_QUERY_USN_JOURNAL = 0x000900F4

USN_REASON_FILE_DELETE = 0x00000200

# ── Windows API Bindings ──────────────────────────────────────────────────
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

CreateFileW = kernel32.CreateFileW
CreateFileW.restype = wintypes.HANDLE
CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
]

ReadFile = kernel32.ReadFile
ReadFile.restype = wintypes.BOOL
ReadFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p
]

SetFilePointerEx = kernel32.SetFilePointerEx
SetFilePointerEx.restype = wintypes.BOOL
SetFilePointerEx.argtypes = [
    wintypes.HANDLE, wintypes.LARGE_INTEGER,
    ctypes.POINTER(wintypes.LARGE_INTEGER), wintypes.DWORD
]

CloseHandle = kernel32.CloseHandle
DeviceIoControl = kernel32.DeviceIoControl


# ── NTFS Structures ───────────────────────────────────────────────────────

class NTFS_VOLUME_DATA_BUFFER(ctypes.Structure):
    _fields_ = [
        ("VolumeSerialNumber", wintypes.LARGE_INTEGER),
        ("NumberSectors", wintypes.LARGE_INTEGER),
        ("TotalClusters", wintypes.LARGE_INTEGER),
        ("FreeClusters", wintypes.LARGE_INTEGER),
        ("TotalReserved", wintypes.LARGE_INTEGER),
        ("BytesPerSector", wintypes.DWORD),
        ("BytesPerCluster", wintypes.DWORD),
        ("BytesPerFileRecordSegment", wintypes.DWORD),
        ("ClustersPerFileRecordSegment", wintypes.DWORD),
        ("MftValidDataLength", wintypes.LARGE_INTEGER),
        ("MftStartLcn", wintypes.LARGE_INTEGER),
        ("Mft2StartLcn", wintypes.LARGE_INTEGER),
        ("MftZoneStart", wintypes.LARGE_INTEGER),
        ("MftZoneEnd", wintypes.LARGE_INTEGER),
    ]

class USN_JOURNAL_DATA(ctypes.Structure):
    _fields_ = [
        ("UsnJournalID", ctypes.c_uint64),
        ("FirstUsn", ctypes.c_int64),
        ("NextUsn", ctypes.c_int64),
        ("LowestValidUsn", ctypes.c_int64),
        ("MaxUsn", ctypes.c_int64),
        ("MaximumSize", ctypes.c_uint64),
        ("AllocationDelta", ctypes.c_uint64),
    ]


# ── NTFS Constants ────────────────────────────────────────────────────────
ATTR_STANDARD_INFORMATION = 0x10
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80
ATTR_END = 0xFFFFFFFF

FILE_NAME_DOS = 2
MFT_RECORD_IN_USE = 0x01
MFT_RECORD_IS_DIRECTORY = 0x02


# ── File Signatures for Deep Scan ─────────────────────────────────────────

FILE_SIGNATURES = [
    # (name, extension, header_bytes, max_size_bytes, footer_bytes_or_None)
    ("JPEG Image",       ".jpg",  b"\xFF\xD8\xFF",                 50_000_000,  b"\xFF\xD9"),
    ("PNG Image",        ".png",  b"\x89PNG\r\n\x1A\n",           50_000_000,  b"IEND\xAE\x42\x60\x82"),
    ("GIF Image",        ".gif",  b"GIF8",                         20_000_000,  b"\x00\x3B"),
    ("BMP Image",        ".bmp",  b"BM",                           50_000_000,  None),
    ("PDF Document",     ".pdf",  b"%PDF",                        200_000_000,  b"%%EOF"),
    ("ZIP/DOCX/XLSX",    ".zip",  b"PK\x03\x04",                 500_000_000,  None),
    ("RAR Archive",      ".rar",  b"Rar!\x1A\x07",               500_000_000,  None),
    ("7-Zip Archive",    ".7z",   b"7z\xBC\xAF\x27\x1C",        500_000_000,  None),
    ("MP3 Audio",        ".mp3",  b"\xFF\xFB",                     50_000_000,  None),
    ("MP3 Audio ID3",    ".mp3",  b"ID3",                          50_000_000,  None),
    ("AVI/WAV",          ".avi",  b"RIFF",                      1_000_000_000,  None),
    ("SQLite Database",  ".db",   b"SQLite format 3\x00",        500_000_000,  None),
    ("EXE/DLL",          ".exe",  b"MZ",                          200_000_000,  None),
    ("TIFF Image LE",    ".tiff", b"II\x2A\x00",                 100_000_000,  None),
    ("TIFF Image BE",    ".tiff", b"MM\x00\x2A",                 100_000_000,  None),
    ("WEBP Image",       ".webp", b"RIFF",                        50_000_000,  None),
    ("XML Document",     ".xml",  b"<?xml",                        50_000_000,  None),
]


def filetime_to_datetime(ft):
    if ft == 0:
        return None
    try:
        EPOCH_DIFF = 116444736000000000
        timestamp = (ft - EPOCH_DIFF) / 10000000
        return datetime(1970, 1, 1) + timedelta(seconds=timestamp)
    except (OSError, OverflowError, ValueError):
        return None


def format_size(size_bytes):
    if size_bytes is None or size_bytes < 0:
        return "N/A"
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}" if unit != "B" else f"{size_bytes} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} PB"


def detect_file_signature(data):
    if not data or len(data) < 4:
        return None
    for name, ext, header, _, _ in FILE_SIGNATURES:
        if data[:len(header)] == header:
            return (name, ext)
    return None


# ── Deleted File Entry ────────────────────────────────────────────────────

class DeletedEntry:
    def __init__(self):
        self.mft_index = 0
        self.filename = ""
        self.full_path = ""
        self.parent_mft_index = 0
        self.is_directory = False
        self.size = 0
        self.created = None
        self.modified = None
        self.accessed = None
        self.data_runs = []
        self.is_resident = False
        self.resident_data = b""
        self.recoverable = False
        self.source = "MFT"
        self.confidence = "Low"
        self.disk_offset = 0
        self.carved_size = 0
        self.signature_match = ""
        self.md5 = ""
        self.usn_reason = ""
        self.recycle_deleted_time = None
        self.recycle_original_path = ""
        self._recycle_r_path = ""  # Path to $R file for recycle bin recovery

    @property
    def file_type(self):
        if self.is_directory:
            return "Folder"
        if self.signature_match:
            return self.signature_match
        ext = os.path.splitext(self.filename)[1].lower()
        type_map = {
            ".txt": "Text", ".doc": "Word", ".docx": "Word", ".pdf": "PDF",
            ".xls": "Excel", ".xlsx": "Excel", ".ppt": "PPT", ".pptx": "PPT",
            ".jpg": "Image", ".jpeg": "Image", ".png": "Image", ".gif": "Image",
            ".bmp": "Image", ".webp": "Image", ".tiff": "Image",
            ".mp3": "Audio", ".wav": "Audio", ".flac": "Audio",
            ".mp4": "Video", ".avi": "Video", ".mkv": "Video", ".mov": "Video",
            ".zip": "Archive", ".rar": "Archive", ".7z": "Archive",
            ".exe": "Program", ".dll": "Library", ".msi": "Installer",
            ".py": "Python", ".js": "JavaScript", ".html": "HTML", ".css": "CSS",
            ".json": "JSON", ".xml": "XML", ".csv": "CSV", ".sql": "SQL",
            ".log": "Log", ".ini": "Config", ".bat": "Batch", ".ps1": "PS",
            ".tmp": "Temp", ".bak": "Backup", ".db": "Database",
        }
        return type_map.get(ext, ext[1:].upper() if ext else "File")


# ══════════════════════════════════════════════════════════════════════════
#  NTFS SCANNER ENGINE
# ══════════════════════════════════════════════════════════════════════════

class NTFSScanner:

    def __init__(self, drive_letter):
        self.drive_letter = drive_letter.upper().rstrip(":\\")
        self.volume_path = f"\\\\.\\{self.drive_letter}:"
        self.handle = None
        self.bytes_per_sector = 512
        self.bytes_per_cluster = 4096
        self.bytes_per_mft_record = 1024
        self.mft_start_lcn = 0
        self.mft_valid_length = 0
        self.total_mft_records = 0
        self.total_clusters = 0
        self.free_clusters = 0
        self.dir_map = {}
        self._cancel = False

    def open_volume(self):
        self.handle = CreateFileW(
            self.volume_path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None, OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_RANDOM_ACCESS, None
        )
        if self.handle == INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            if error == 5:
                raise PermissionError(
                    "Access denied. Run as Administrator.\n"
                    "Right-click → 'Run as administrator'")
            raise OSError(f"Cannot open volume {self.volume_path} (error {error})")

    def read_volume_data(self):
        vol_data = NTFS_VOLUME_DATA_BUFFER()
        bytes_returned = wintypes.DWORD(0)
        result = DeviceIoControl(
            self.handle, FSCTL_GET_NTFS_VOLUME_DATA,
            None, 0, ctypes.byref(vol_data), ctypes.sizeof(vol_data),
            ctypes.byref(bytes_returned), None)
        if not result:
            raise OSError(f"DeviceIoControl failed (error {ctypes.get_last_error()})")

        self.bytes_per_sector = vol_data.BytesPerSector
        self.bytes_per_cluster = vol_data.BytesPerCluster
        self.bytes_per_mft_record = vol_data.BytesPerFileRecordSegment
        self.mft_start_lcn = vol_data.MftStartLcn
        self.mft_valid_length = vol_data.MftValidDataLength
        self.total_mft_records = self.mft_valid_length // self.bytes_per_mft_record
        self.total_clusters = vol_data.TotalClusters
        self.free_clusters = vol_data.FreeClusters

        logger.info(f"Volume {self.drive_letter}: | "
                    f"Sector={self.bytes_per_sector} Cluster={self.bytes_per_cluster} "
                    f"MFTRec={self.bytes_per_mft_record} | "
                    f"MFT LCN={self.mft_start_lcn} Size={format_size(self.mft_valid_length)} "
                    f"Records={self.total_mft_records:,} | "
                    f"Clusters={self.total_clusters:,} Free={self.free_clusters:,}")

    def _seek(self, offset):
        new_pos = wintypes.LARGE_INTEGER(0)
        if not SetFilePointerEx(self.handle, offset, ctypes.byref(new_pos), FILE_BEGIN):
            raise OSError(f"Seek failed (error {ctypes.get_last_error()})")

    def _read(self, size):
        aligned = ((size + self.bytes_per_sector - 1) // self.bytes_per_sector) * self.bytes_per_sector
        buf = ctypes.create_string_buffer(aligned)
        bytes_read = wintypes.DWORD(0)
        if not ReadFile(self.handle, buf, aligned, ctypes.byref(bytes_read), None):
            raise OSError(f"Read failed (error {ctypes.get_last_error()})")
        return buf.raw[:size]

    def _read_at(self, offset, size):
        self._seek(offset)
        return self._read(size)

    def _parse_data_runs(self, data):
        runs = []
        pos = 0
        prev_offset = 0
        while pos < len(data):
            header = data[pos]
            if header == 0:
                break
            pos += 1
            length_size = header & 0x0F
            offset_size = (header >> 4) & 0x0F
            if length_size == 0:
                break
            run_length = int.from_bytes(data[pos:pos + length_size], "little", signed=False)
            pos += length_size
            if offset_size > 0:
                run_offset = int.from_bytes(data[pos:pos + offset_size], "little", signed=True)
                pos += offset_size
                prev_offset += run_offset
                runs.append((prev_offset, run_length))
            else:
                runs.append((0, run_length))
        return runs

    # ── MFT Record Parser ────────────────────────────────────────────────

    def _parse_mft_record(self, record_data, mft_index):
        if len(record_data) < 48 or record_data[0:4] != b"FILE":
            return None

        # Apply fixup
        update_offset = struct.unpack_from("<H", record_data, 4)[0]
        update_count = struct.unpack_from("<H", record_data, 6)[0]
        if update_offset < 42 or update_offset + update_count * 2 > len(record_data):
            return None

        record_data = bytearray(record_data)
        update_seq = struct.unpack_from("<H", record_data, update_offset)[0]
        for i in range(1, update_count):
            fixup_pos = update_offset + i * 2
            target_pos = i * self.bytes_per_sector - 2
            if target_pos + 2 <= len(record_data) and fixup_pos + 2 <= len(record_data):
                if struct.unpack_from("<H", record_data, target_pos)[0] == update_seq:
                    struct.pack_into("<H", record_data, target_pos,
                                    struct.unpack_from("<H", record_data, fixup_pos)[0])

        flags = struct.unpack_from("<H", record_data, 22)[0]
        is_in_use = bool(flags & MFT_RECORD_IN_USE)
        is_directory = bool(flags & MFT_RECORD_IS_DIRECTORY)

        if is_in_use:
            self._extract_dir_name(record_data, mft_index, is_directory)
            return None

        attr_offset = struct.unpack_from("<H", record_data, 20)[0]
        if attr_offset < 20 or attr_offset >= len(record_data):
            return None

        entry = DeletedEntry()
        entry.mft_index = mft_index
        entry.is_directory = is_directory
        entry.source = "MFT"

        pos = attr_offset
        found_filename = False
        std_times = {}

        while pos + 16 <= len(record_data):
            attr_type = struct.unpack_from("<I", record_data, pos)[0]
            if attr_type == ATTR_END or attr_type == 0:
                break
            attr_length = struct.unpack_from("<I", record_data, pos + 4)[0]
            if attr_length < 16 or pos + attr_length > len(record_data):
                break

            non_resident = record_data[pos + 8]

            if attr_type == ATTR_STANDARD_INFORMATION and not non_resident:
                co = struct.unpack_from("<H", record_data, pos + 20)[0]
                cl = struct.unpack_from("<I", record_data, pos + 16)[0]
                si = pos + co
                if si + 32 <= len(record_data) and cl >= 32:
                    std_times["created"] = filetime_to_datetime(struct.unpack_from("<Q", record_data, si)[0])
                    std_times["modified"] = filetime_to_datetime(struct.unpack_from("<Q", record_data, si + 8)[0])
                    std_times["accessed"] = filetime_to_datetime(struct.unpack_from("<Q", record_data, si + 24)[0])

            elif attr_type == ATTR_FILE_NAME and not non_resident:
                co = struct.unpack_from("<H", record_data, pos + 20)[0]
                cl = struct.unpack_from("<I", record_data, pos + 16)[0]
                fn = pos + co
                if fn + 66 <= len(record_data) and cl >= 66:
                    parent_ref = struct.unpack_from("<Q", record_data, fn)[0]
                    entry.parent_mft_index = parent_ref & 0x0000FFFFFFFFFFFF
                    if not std_times:
                        entry.created = filetime_to_datetime(struct.unpack_from("<Q", record_data, fn + 8)[0])
                        entry.modified = filetime_to_datetime(struct.unpack_from("<Q", record_data, fn + 16)[0])
                        entry.accessed = filetime_to_datetime(struct.unpack_from("<Q", record_data, fn + 32)[0])
                    real_size = struct.unpack_from("<Q", record_data, fn + 48)[0]
                    name_length = record_data[fn + 64]
                    name_ns = record_data[fn + 65]
                    if name_ns == FILE_NAME_DOS and found_filename:
                        pos += attr_length
                        continue
                    if fn + 66 + name_length * 2 <= len(record_data):
                        try:
                            name = record_data[fn + 66:fn + 66 + name_length * 2].decode("utf-16-le")
                            entry.filename = name
                            if not entry.size:
                                entry.size = real_size
                            found_filename = True
                        except (UnicodeDecodeError, ValueError):
                            pass

            elif attr_type == ATTR_DATA:
                if non_resident:
                    dr_off = struct.unpack_from("<H", record_data, pos + 32)[0]
                    entry.size = struct.unpack_from("<Q", record_data, pos + 48)[0]
                    entry.data_runs = self._parse_data_runs(record_data[pos + dr_off:pos + attr_length])
                    entry.is_resident = False
                    entry.recoverable = len(entry.data_runs) > 0
                    entry.confidence = "High" if entry.data_runs else "Low"
                else:
                    co = struct.unpack_from("<H", record_data, pos + 20)[0]
                    cl = struct.unpack_from("<I", record_data, pos + 16)[0]
                    ds = pos + co
                    if ds + cl <= len(record_data):
                        entry.resident_data = bytes(record_data[ds:ds + cl])
                        entry.is_resident = True
                        entry.size = cl
                        entry.recoverable = True
                        entry.confidence = "High"

            pos += attr_length

        if std_times:
            entry.created = std_times.get("created", entry.created)
            entry.modified = std_times.get("modified", entry.modified)
            entry.accessed = std_times.get("accessed", entry.accessed)

        if not found_filename or not entry.filename or mft_index < 24 or entry.filename in (".", ".."):
            return None

        if entry.is_resident and entry.resident_data:
            sig = detect_file_signature(entry.resident_data)
            if sig:
                entry.signature_match = sig[0]

        if entry.is_directory:
            entry.recoverable = False
            entry.confidence = "N/A"

        return entry

    def _extract_dir_name(self, record_data, mft_index, is_directory):
        if not is_directory:
            return
        attr_offset = struct.unpack_from("<H", record_data, 20)[0]
        pos = attr_offset
        while pos + 16 <= len(record_data):
            attr_type = struct.unpack_from("<I", record_data, pos)[0]
            if attr_type == ATTR_END or attr_type == 0:
                break
            attr_length = struct.unpack_from("<I", record_data, pos + 4)[0]
            if attr_length < 16 or pos + attr_length > len(record_data):
                break
            if attr_type == ATTR_FILE_NAME and not record_data[pos + 8]:
                co = struct.unpack_from("<H", record_data, pos + 20)[0]
                cl = struct.unpack_from("<I", record_data, pos + 16)[0]
                fn = pos + co
                if fn + 66 <= len(record_data) and cl >= 66:
                    nl = record_data[fn + 64]
                    ns = record_data[fn + 65]
                    pr = struct.unpack_from("<Q", record_data, fn)[0] & 0x0000FFFFFFFFFFFF
                    if ns != FILE_NAME_DOS and fn + 66 + nl * 2 <= len(record_data):
                        try:
                            name = record_data[fn + 66:fn + 66 + nl * 2].decode("utf-16-le")
                            self.dir_map[mft_index] = (name, pr)
                        except (UnicodeDecodeError, ValueError):
                            pass
                        break
            pos += attr_length

    def _resolve_path(self, entry):
        parts = [entry.filename]
        parent = entry.parent_mft_index
        seen = set()
        while parent in self.dir_map and parent not in seen:
            seen.add(parent)
            name, grandparent = self.dir_map[parent]
            if parent == 5:
                break
            parts.append(name)
            parent = grandparent
        parts.reverse()
        entry.full_path = f"{self.drive_letter}:\\" + "\\".join(parts)

    # ── Scan Mode 1: MFT ─────────────────────────────────────────────────

    def scan_mft(self, progress_callback=None, include_system=False):
        self._cancel = False
        self.dir_map[5] = ("", 5)

        mft_offset = self.mft_start_lcn * self.bytes_per_cluster
        record_size = self.bytes_per_mft_record
        total = self.total_mft_records
        CHUNK = 1024
        records_done = 0
        mft_entries = []
        t0 = time.time()

        logger.info(f"MFT Scan: {total:,} records...")

        while records_done < total:
            if self._cancel:
                break
            cur_chunk = min(CHUNK, total - records_done)
            read_sz = cur_chunk * record_size
            aligned = ((read_sz + self.bytes_per_sector - 1) // self.bytes_per_sector) * self.bytes_per_sector
            try:
                data = self._read_at(mft_offset + records_done * record_size, aligned)
            except OSError:
                records_done += cur_chunk
                continue
            for i in range(cur_chunk):
                try:
                    entry = self._parse_mft_record(
                        data[i * record_size:(i + 1) * record_size],
                        records_done + i)
                    if entry:
                        if not include_system and entry.filename.startswith(("$", "~")):
                            continue
                        mft_entries.append(entry)
                except Exception:
                    pass
            records_done += cur_chunk
            if progress_callback and records_done % (CHUNK * 4) == 0:
                elapsed = time.time() - t0
                eta = int((elapsed / records_done) * (total - records_done)) if records_done else 0
                progress_callback(records_done, total, len(mft_entries),
                                  f"MFT: {records_done:,}/{total:,} | Found: {len(mft_entries):,} | ETA: {eta}s")

        for e in mft_entries:
            self._resolve_path(e)
        if progress_callback:
            progress_callback(total, total, len(mft_entries),
                              f"MFT complete — {len(mft_entries):,} deleted items")
        logger.info(f"MFT: {len(mft_entries)} deleted entries")
        return mft_entries

    # ── Scan Mode 2: Deep Scan / File Carving ─────────────────────────────

    def scan_deep(self, progress_callback=None, max_carve_mb=50):
        self._cancel = False
        carved = []

        header_map = defaultdict(list)
        for sig in FILE_SIGNATURES:
            header_map[sig[2][:2]].append(sig)
        max_hdr = max(len(s[2]) for s in FILE_SIGNATURES)
        max_carve = max_carve_mb * 1024 * 1024

        SCAN_CLUSTERS = 256
        scan_bytes = SCAN_CLUSTERS * self.bytes_per_cluster
        total_bytes = self.total_clusters * self.bytes_per_cluster
        offset = 0
        fid = 0
        t0 = time.time()

        logger.info(f"Deep Scan: {format_size(total_bytes)}...")

        while offset < total_bytes:
            if self._cancel:
                break
            try:
                data = self._read_at(offset, scan_bytes)
            except OSError:
                offset += scan_bytes
                continue

            pos = 0
            while pos < len(data) - max_hdr:
                if self._cancel:
                    break
                key = data[pos:pos + 2]
                if key not in header_map:
                    pos += self.bytes_per_sector
                    continue

                matched = False
                for name, ext, header, max_size, footer in header_map[key]:
                    if data[pos:pos + len(header)] != header:
                        continue
                    disk_pos = offset + pos
                    csz = min(max_size, max_carve)

                    if footer:
                        fi = data.find(footer, pos + len(header), min(pos + csz, len(data)))
                        if fi != -1:
                            csz = fi - pos + len(footer)
                        else:
                            csz = min(csz, len(data) - pos)
                    else:
                        csz = min(csz, len(data) - pos)

                    if csz < 64:
                        break

                    entry = DeletedEntry()
                    entry.source = "DeepScan"
                    fid += 1
                    entry.mft_index = -fid
                    entry.filename = f"carved_{fid:06d}{ext}"
                    entry.full_path = f"{self.drive_letter}:\\[Unallocated]\\{entry.filename}"
                    entry.size = csz
                    entry.carved_size = csz
                    entry.disk_offset = disk_pos
                    entry.signature_match = name
                    entry.recoverable = True
                    entry.confidence = "Medium" if footer and fi != -1 else "Low"
                    carved.append(entry)
                    pos += max(csz, self.bytes_per_sector)
                    matched = True
                    break

                if not matched:
                    pos += self.bytes_per_sector

            offset += scan_bytes
            if progress_callback:
                pct = min(offset / total_bytes, 1.0)
                elapsed = time.time() - t0
                eta = int((elapsed / pct) * (1 - pct)) if pct > 0.001 else 0
                progress_callback(int(pct * 10000), 10000, len(carved),
                                  f"Deep: {format_size(offset)}/{format_size(total_bytes)} | "
                                  f"Carved: {len(carved):,} | ETA: {eta}s")

        if progress_callback:
            progress_callback(10000, 10000, len(carved),
                              f"Deep Scan complete — {len(carved):,} carved files")
        logger.info(f"Deep Scan: {len(carved)} carved files")
        return carved

    # ── Scan Mode 3: Recycle Bin ──────────────────────────────────────────

    def scan_recycle_bin(self, progress_callback=None):
        entries = []
        recycle_path = f"{self.drive_letter}:\\$Recycle.Bin"

        if not os.path.exists(recycle_path):
            if progress_callback:
                progress_callback(1, 1, 0, "No Recycle Bin on this drive")
            return entries

        logger.info(f"Recycle Bin: {recycle_path}")
        fid = 0

        try:
            sid_dirs = os.listdir(recycle_path)
        except PermissionError:
            if progress_callback:
                progress_callback(1, 1, 0, "Cannot access Recycle Bin (permission denied)")
            return entries

        for sid in sid_dirs:
            if self._cancel:
                break
            sid_path = os.path.join(recycle_path, sid)
            if not os.path.isdir(sid_path):
                continue
            try:
                files = os.listdir(sid_path)
            except PermissionError:
                continue

            for i_file in (f for f in files if f.startswith("$I")):
                if self._cancel:
                    break
                i_path = os.path.join(sid_path, i_file)
                r_file = "$R" + i_file[2:]
                r_path = os.path.join(sid_path, r_file)

                try:
                    with open(i_path, "rb") as f:
                        i_data = f.read()
                    if len(i_data) < 28:
                        continue

                    version = struct.unpack_from("<Q", i_data, 0)[0]
                    if version == 2:
                        orig_size = struct.unpack_from("<Q", i_data, 8)[0]
                        del_ft = struct.unpack_from("<Q", i_data, 16)[0]
                        nl = struct.unpack_from("<I", i_data, 24)[0]
                        orig_name = i_data[28:28 + nl * 2].decode("utf-16-le").rstrip("\x00") if 28 + nl * 2 <= len(i_data) else i_file
                    elif version == 1:
                        orig_size = struct.unpack_from("<Q", i_data, 8)[0]
                        del_ft = struct.unpack_from("<Q", i_data, 16)[0]
                        orig_name = i_data[24:24 + 520].decode("utf-16-le").rstrip("\x00")
                    else:
                        continue

                    entry = DeletedEntry()
                    entry.source = "RecycleBin"
                    fid += 1
                    entry.mft_index = -10000 - fid
                    entry.filename = os.path.basename(orig_name)
                    entry.full_path = orig_name
                    entry.recycle_original_path = orig_name
                    entry.recycle_deleted_time = filetime_to_datetime(del_ft)
                    entry.modified = entry.recycle_deleted_time
                    entry.size = orig_size
                    entry.is_directory = os.path.isdir(r_path) if os.path.exists(r_path) else False

                    if os.path.exists(r_path):
                        entry.recoverable = True
                        entry.confidence = "High"
                        entry._recycle_r_path = r_path
                    else:
                        entry.recoverable = False
                        entry.confidence = "Low"

                    entries.append(entry)
                except Exception as e:
                    logger.debug(f"Recycle parse error {i_file}: {e}")

        if progress_callback:
            progress_callback(1, 1, len(entries), f"Recycle Bin — {len(entries):,} items")
        logger.info(f"Recycle Bin: {len(entries)} entries")
        return entries

    # ── Scan Mode 4: USN Journal ──────────────────────────────────────────

    def scan_usn_journal(self, progress_callback=None, days_back=30):
        self._cancel = False
        usn_entries = []

        try:
            jdata = USN_JOURNAL_DATA()
            br = wintypes.DWORD(0)
            if not DeviceIoControl(self.handle, FSCTL_QUERY_USN_JOURNAL,
                                   None, 0, ctypes.byref(jdata), ctypes.sizeof(jdata),
                                   ctypes.byref(br), None):
                err = ctypes.get_last_error()
                logger.warning(f"USN Journal unavailable (error {err})")
                if progress_callback:
                    progress_callback(1, 1, 0, f"USN Journal unavailable (error {err})")
                return usn_entries

            logger.info(f"USN Journal ID={jdata.UsnJournalID} range={jdata.FirstUsn}-{jdata.NextUsn}")

            BUF = 65536
            out_buf = ctypes.create_string_buffer(BUF)
            enum_data = struct.pack("<QqQ", 0, jdata.LowestValidUsn, jdata.NextUsn)
            enum_buf = ctypes.create_string_buffer(enum_data)

            cutoff = datetime.now() - timedelta(days=days_back)
            seen = set()
            n_read = 0
            fid = 0

            while not self._cancel:
                br = wintypes.DWORD(0)
                if not DeviceIoControl(self.handle, FSCTL_ENUM_USN_DATA,
                                       enum_buf, len(enum_buf),
                                       out_buf, BUF, ctypes.byref(br), None):
                    break
                returned = br.value
                if returned <= 8:
                    break

                data = out_buf.raw[:returned]
                next_ref = struct.unpack_from("<Q", data, 0)[0]

                pos = 8
                while pos + 60 <= returned:
                    rec_len = struct.unpack_from("<I", data, pos)[0]
                    if rec_len == 0 or pos + rec_len > returned:
                        break

                    reason = struct.unpack_from("<I", data, pos + 40)[0]
                    if reason & USN_REASON_FILE_DELETE:
                        ts_ft = struct.unpack_from("<Q", data, pos + 32)[0]
                        ts = filetime_to_datetime(ts_ft)
                        if ts and ts >= cutoff:
                            fref = struct.unpack_from("<Q", data, pos + 8)[0] & 0x0000FFFFFFFFFFFF
                            pref = struct.unpack_from("<Q", data, pos + 16)[0] & 0x0000FFFFFFFFFFFF
                            fattrs = struct.unpack_from("<I", data, pos + 52)[0]
                            fnl = struct.unpack_from("<H", data, pos + 56)[0]
                            fno = struct.unpack_from("<H", data, pos + 58)[0]
                            ns = pos + fno
                            fname = data[ns:ns + fnl].decode("utf-16-le", errors="replace") if ns + fnl <= returned else f"unknown_{fref}"

                            dk = (fref, fname)
                            if dk not in seen:
                                seen.add(dk)
                                entry = DeletedEntry()
                                entry.source = "USN"
                                fid += 1
                                entry.mft_index = fref
                                entry.filename = fname
                                entry.parent_mft_index = pref
                                entry.modified = ts
                                entry.is_directory = bool(fattrs & 0x10)
                                reasons = []
                                if reason & 0x00000200: reasons.append("DELETE")
                                if reason & 0x80000000: reasons.append("CLOSE")
                                if reason & 0x00000100: reasons.append("RENAME")
                                entry.usn_reason = " | ".join(reasons) if reasons else hex(reason)
                                entry.confidence = "Medium"
                                entry.recoverable = False
                                usn_entries.append(entry)

                    n_read += 1
                    pos += rec_len

                enum_data = struct.pack("<QqQ", next_ref, jdata.LowestValidUsn, jdata.NextUsn)
                enum_buf = ctypes.create_string_buffer(enum_data)

                if progress_callback and n_read % 5000 == 0:
                    progress_callback(n_read, n_read + 10000, len(usn_entries),
                                      f"USN: {n_read:,} records | Deletes: {len(usn_entries):,}")

        except Exception as e:
            logger.warning(f"USN scan error: {e}")

        for e in usn_entries:
            self._resolve_path(e)
        if progress_callback:
            progress_callback(1, 1, len(usn_entries), f"USN Journal — {len(usn_entries):,} delete events")
        logger.info(f"USN: {len(usn_entries)} delete events")
        return usn_entries

    # ── Recovery Engine ───────────────────────────────────────────────────

    def recover_file(self, entry, output_path, verify=False):
        try:
            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            if entry.is_directory:
                os.makedirs(output_path, exist_ok=True)
                return True, "Directory created", ""

            # Recycle bin: copy $R file
            if entry.source == "RecycleBin" and entry._recycle_r_path:
                import shutil
                src = entry._recycle_r_path
                if os.path.exists(src):
                    if os.path.isdir(src):
                        shutil.copytree(src, output_path)
                    else:
                        shutil.copy2(src, output_path)
                    md5 = self._md5(output_path) if verify and os.path.isfile(output_path) else ""
                    return True, f"Recovered from Recycle Bin ({format_size(entry.size)})", md5
                return False, "$R data file missing", ""

            # Deep scan carve
            if entry.source == "DeepScan" and entry.disk_offset:
                data = self._read_at(entry.disk_offset, entry.carved_size)
                with open(output_path, "wb") as f:
                    f.write(data)
                md5 = self._md5(output_path) if verify else ""
                return True, f"Carved {format_size(entry.carved_size)}", md5

            # Resident data
            if entry.is_resident and entry.resident_data:
                with open(output_path, "wb") as f:
                    f.write(entry.resident_data)
                md5 = self._md5(output_path) if verify else ""
                return True, f"Recovered {format_size(len(entry.resident_data))} (resident)", md5

            # Data runs
            if not entry.data_runs:
                return False, "No data runs — cannot recover", ""

            remaining = entry.size
            with open(output_path, "wb") as f:
                for coff, ccnt in entry.data_runs:
                    if coff == 0:
                        nb = min(ccnt * self.bytes_per_cluster, remaining)
                        f.write(b"\x00" * nb)
                        remaining -= nb
                        continue
                    data = self._read_at(coff * self.bytes_per_cluster, ccnt * self.bytes_per_cluster)
                    wb = min(len(data), remaining)
                    f.write(data[:wb])
                    remaining -= wb
                    if remaining <= 0:
                        break

            md5 = self._md5(output_path) if verify else ""
            return True, f"Recovered {format_size(entry.size)}", md5

        except Exception as e:
            return False, f"Failed: {e}", ""

    def _md5(self, path):
        try:
            h = hashlib.md5()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    def cancel(self):
        self._cancel = True

    def close(self):
        if self.handle and self.handle != INVALID_HANDLE_VALUE:
            CloseHandle(self.handle)
            self.handle = None


# ══════════════════════════════════════════════════════════════════════════
#  GUI APPLICATION
# ══════════════════════════════════════════════════════════════════════════

class FileRescueApp:
    C = {
        "bg": "#1a1b2e", "surface": "#242540", "surface2": "#2e2f50",
        "accent": "#7c3aed", "accent_h": "#6d28d9", "accent2": "#3b82f6",
        "ok": "#10b981", "warn": "#f59e0b", "err": "#ef4444", "info": "#06b6d4",
        "text": "#e2e8f0", "dim": "#94a3b8", "bright": "#f8fafc", "border": "#3b3b5c",
    }

    def __init__(self):
        self.root = tk.Tk()
        self.root.title("FileRescue Pro — Advanced Deleted File Recovery")
        self.root.geometry("1280x820")
        self.root.minsize(1000, 650)
        self.root.configure(bg=self.C["bg"])
        try:
            self.root.iconbitmap(default="")
        except:
            pass

        self.scanner = None
        self.all_entries = []
        self.filtered_entries = []
        self.scan_thread = None
        self.is_scanning = False

        self._styles()
        self._build()
        self._check_admin()

    def _styles(self):
        s = ttk.Style()
        s.theme_use("clam")
        C = self.C
        s.configure(".", background=C["bg"], foreground=C["text"])
        s.configure("TFrame", background=C["bg"])
        s.configure("TLabel", background=C["bg"], foreground=C["text"], font=("Segoe UI", 10))
        s.configure("Title.TLabel", font=("Segoe UI", 16, "bold"), foreground=C["bright"])
        s.configure("Sub.TLabel", font=("Segoe UI", 10), foreground=C["dim"])
        s.configure("Stat.TLabel", font=("Segoe UI", 9), foreground=C["dim"])
        s.configure("Stats.TLabel", font=("Segoe UI", 10, "bold"), foreground=C["accent"])
        s.configure("Sec.TLabel", font=("Segoe UI", 10, "bold"), foreground=C["accent2"])
        s.configure("Accent.TButton", font=("Segoe UI", 10, "bold"),
                     background=C["accent"], foreground="white", padding=(16, 8))
        s.map("Accent.TButton", background=[("active", C["accent_h"]), ("disabled", C["surface2"])])
        s.configure("Green.TButton", font=("Segoe UI", 10, "bold"),
                     background=C["ok"], foreground="white", padding=(16, 8))
        s.map("Green.TButton", background=[("active", "#059669"), ("disabled", C["surface2"])])
        s.configure("TButton", font=("Segoe UI", 9), padding=(12, 6))
        s.configure("TCheckbutton", background=C["bg"], foreground=C["text"], font=("Segoe UI", 9))
        s.configure("TCombobox", fieldbackground=C["surface2"], background=C["surface2"],
                     foreground=C["text"], selectbackground=C["accent"], padding=5)
        s.configure("TEntry", fieldbackground=C["surface2"], foreground=C["text"], padding=5)
        s.configure("A.Horizontal.TProgressbar", troughcolor=C["surface2"], background=C["accent"], thickness=6)
        s.configure("TNotebook", background=C["bg"], borderwidth=0)
        s.configure("TNotebook.Tab", background=C["surface2"], foreground=C["dim"],
                     padding=(14, 7), font=("Segoe UI", 10))
        s.map("TNotebook.Tab", background=[("selected", C["accent"])], foreground=[("selected", "white")])
        s.configure("Treeview", background=C["surface"], foreground=C["text"],
                     fieldbackground=C["surface"], rowheight=26, font=("Segoe UI", 9))
        s.configure("Treeview.Heading", background=C["surface2"], foreground=C["bright"],
                     font=("Segoe UI", 9, "bold"))
        s.map("Treeview", background=[("selected", C["accent"])], foreground=[("selected", "white")])

    def _build(self):
        C = self.C
        m = ttk.Frame(self.root)
        m.pack(fill="both", expand=True, padx=12, pady=12)

        # Header
        h = ttk.Frame(m); h.pack(fill="x", pady=(0, 8))
        ttk.Label(h, text="🔍 FileRescue Pro", style="Title.TLabel").pack(side="left")
        ttk.Label(h, text="v2.0 — Advanced Deleted File & Folder Recovery",
                  style="Sub.TLabel").pack(side="left", padx=(10, 0), pady=(5, 0))

        # ── Row 1: Drive + Scan modes ──
        r1 = ttk.Frame(m); r1.pack(fill="x", pady=(0, 4))
        ttk.Label(r1, text="Drive:").pack(side="left", padx=(0, 4))
        self.drive_var = tk.StringVar()
        drives = self._drives()
        self.drv_cb = ttk.Combobox(r1, textvariable=self.drive_var, values=drives, width=5, state="readonly")
        self.drv_cb.pack(side="left", padx=(0, 12))
        if drives:
            self.drv_cb.current(0)

        ttk.Label(r1, text="Scan Modes:", style="Sec.TLabel").pack(side="left", padx=(0, 6))
        self.chk_mft = tk.BooleanVar(value=True)
        self.chk_deep = tk.BooleanVar(value=False)
        self.chk_rb = tk.BooleanVar(value=True)
        self.chk_usn = tk.BooleanVar(value=True)
        self.chk_sys = tk.BooleanVar(value=False)

        ttk.Checkbutton(r1, text="MFT Scan", variable=self.chk_mft).pack(side="left", padx=3)
        ttk.Checkbutton(r1, text="Deep Scan (Carving)", variable=self.chk_deep).pack(side="left", padx=3)
        ttk.Checkbutton(r1, text="Recycle Bin", variable=self.chk_rb).pack(side="left", padx=3)
        ttk.Checkbutton(r1, text="USN Journal", variable=self.chk_usn).pack(side="left", padx=3)
        ttk.Checkbutton(r1, text="System Files", variable=self.chk_sys).pack(side="left", padx=(12, 3))

        # ── Row 2: Buttons + Filters ──
        r2 = ttk.Frame(m); r2.pack(fill="x", pady=(0, 4))

        self.scan_btn = ttk.Button(r2, text="▶  Start Scan", style="Accent.TButton", command=self._start)
        self.scan_btn.pack(side="left", padx=(0, 4))
        self.stop_btn = ttk.Button(r2, text="⏹ Cancel", command=self._cancel, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 16))

        ttk.Label(r2, text="Filter:").pack(side="left", padx=(0, 3))
        self.filt_var = tk.StringVar()
        self.filt_var.trace_add("write", lambda *_: self._filter())
        ttk.Entry(r2, textvariable=self.filt_var, width=18).pack(side="left", padx=(0, 6))

        ttk.Label(r2, text="Type:").pack(side="left", padx=(0, 3))
        self.type_var = tk.StringVar(value="All")
        self.type_cb = ttk.Combobox(r2, textvariable=self.type_var, values=["All"], width=9, state="readonly")
        self.type_cb.pack(side="left", padx=(0, 6))
        self.type_cb.bind("<<ComboboxSelected>>", lambda e: self._filter())

        ttk.Label(r2, text="Source:").pack(side="left", padx=(0, 3))
        self.src_var = tk.StringVar(value="All")
        self.src_cb = ttk.Combobox(r2, textvariable=self.src_var,
                                    values=["All", "MFT", "DeepScan", "RecycleBin", "USN"],
                                    width=9, state="readonly")
        self.src_cb.pack(side="left", padx=(0, 6))
        self.src_cb.bind("<<ComboboxSelected>>", lambda e: self._filter())

        ttk.Label(r2, text="Confidence:").pack(side="left", padx=(0, 3))
        self.conf_var = tk.StringVar(value="All")
        self.conf_cb = ttk.Combobox(r2, textvariable=self.conf_var,
                                     values=["All", "High", "Medium", "Low"], width=7, state="readonly")
        self.conf_cb.pack(side="left", padx=(0, 6))
        self.conf_cb.bind("<<ComboboxSelected>>", lambda e: self._filter())

        # Right side
        self.csv_btn = ttk.Button(r2, text="📋 Export CSV", command=self._csv, state="disabled")
        self.csv_btn.pack(side="right", padx=(3, 0))
        self.rec_btn = ttk.Button(r2, text="💾 Recover Selected", style="Green.TButton",
                                   command=self._recover, state="disabled")
        self.rec_btn.pack(side="right", padx=(3, 0))
        self.verify_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(r2, text="MD5", variable=self.verify_var).pack(side="right", padx=3)
        self.paths_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(r2, text="Keep Paths", variable=self.paths_var).pack(side="right", padx=3)

        # ── Progress ──
        pf = ttk.Frame(m); pf.pack(fill="x", pady=(0, 3))
        self.prog_var = tk.DoubleVar()
        ttk.Progressbar(pf, variable=self.prog_var, maximum=100,
                         style="A.Horizontal.TProgressbar").pack(fill="x", side="left", expand=True, padx=(0, 10))
        self.status_var = tk.StringVar(value="Ready — select scan modes and click Start Scan")
        ttk.Label(pf, textvariable=self.status_var, style="Stat.TLabel").pack(side="right")

        # ── PanedWindow: Table + Preview ──
        pw = ttk.PanedWindow(m, orient="vertical")
        pw.pack(fill="both", expand=True, pady=(3, 6))

        # Table
        tf = ttk.Frame(pw); pw.add(tf, weight=3)
        cols = ("filename", "path", "size", "type", "source", "modified", "confidence")
        self.tree = ttk.Treeview(tf, columns=cols, show="headings", selectmode="extended")
        for c, t, w, a in [
            ("filename", "File Name", 200, "w"), ("path", "Original Path", 270, "w"),
            ("size", "Size", 75, "e"), ("type", "Type", 75, "center"),
            ("source", "Source", 70, "center"), ("modified", "Modified", 125, "w"),
            ("confidence", "Recovery", 70, "center")]:
            self.tree.heading(c, text=t, command=lambda col=c: self._sort(col))
            self.tree.column(c, width=w, minwidth=50, anchor=a)

        vs = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        hs = ttk.Scrollbar(tf, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")
        hs.grid(row=1, column=0, sticky="ew")
        tf.grid_columnconfigure(0, weight=1)
        tf.grid_rowconfigure(0, weight=1)
        self.tree.bind("<<TreeviewSelect>>", self._on_sel)

        # Preview Notebook
        pv = ttk.Frame(pw); pw.add(pv, weight=1)
        pvh = ttk.Frame(pv); pvh.pack(fill="x")
        ttk.Label(pvh, text="▼ Preview / Details", style="Sec.TLabel").pack(side="left")
        self.prev_info = tk.StringVar(value="Select a file to preview")
        ttk.Label(pvh, textvariable=self.prev_info, style="Stat.TLabel").pack(side="right")

        self.nb = ttk.Notebook(pv)
        self.nb.pack(fill="both", expand=True, pady=(3, 0))

        # Hex tab
        hf = ttk.Frame(self.nb); self.nb.add(hf, text="  Hex View  ")
        self.hex_w = tk.Text(hf, font=("Consolas", 9), wrap="none", bg=C["surface"],
                              fg=C["text"], insertbackground=C["text"],
                              selectbackground=C["accent"], state="disabled", height=8)
        hvs = ttk.Scrollbar(hf, orient="vertical", command=self.hex_w.yview)
        hhs = ttk.Scrollbar(hf, orient="horizontal", command=self.hex_w.xview)
        self.hex_w.configure(yscrollcommand=hvs.set, xscrollcommand=hhs.set)
        self.hex_w.grid(row=0, column=0, sticky="nsew")
        hvs.grid(row=0, column=1, sticky="ns")
        hhs.grid(row=1, column=0, sticky="ew")
        hf.grid_columnconfigure(0, weight=1)
        hf.grid_rowconfigure(0, weight=1)

        # Details tab
        df = ttk.Frame(self.nb); self.nb.add(df, text="  File Details  ")
        self.det_w = tk.Text(df, font=("Segoe UI", 10), wrap="word", bg=C["surface"],
                              fg=C["text"], insertbackground=C["text"],
                              selectbackground=C["accent"], state="disabled", height=8, padx=10, pady=8)
        dvs = ttk.Scrollbar(df, orient="vertical", command=self.det_w.yview)
        self.det_w.configure(yscrollcommand=dvs.set)
        self.det_w.grid(row=0, column=0, sticky="nsew")
        dvs.grid(row=0, column=1, sticky="ns")
        df.grid_columnconfigure(0, weight=1)
        df.grid_rowconfigure(0, weight=1)

        # Context menu
        self.ctx = tk.Menu(self.root, tearoff=0, bg=C["surface2"], fg=C["text"],
                           activebackground=C["accent"])
        self.ctx.add_command(label="💾  Recover Selected", command=self._recover)
        self.ctx.add_command(label="📋  Copy Path", command=self._cp_path)
        self.ctx.add_command(label="📋  Copy Filename", command=self._cp_name)
        self.ctx.add_separator()
        self.ctx.add_command(label="☑  Select All", command=self._sel_all)
        self.ctx.add_command(label="☑  Select Recoverable", command=self._sel_rec)
        self.ctx.add_separator()
        self.ctx.add_command(label="📊  Export CSV", command=self._csv)
        self.tree.bind("<Button-3>", lambda e: self._show_ctx(e))

        # Footer
        ft = ttk.Frame(m); ft.pack(fill="x")
        self.stats_var = tk.StringVar(value="No scan results")
        ttk.Label(ft, textvariable=self.stats_var, style="Stats.TLabel").pack(side="left")
        ttk.Label(ft, text="⚠ Recover to a DIFFERENT drive  |  Run as Administrator",
                  foreground=C["warn"], font=("Segoe UI", 9)).pack(side="right")

    # ── Helpers ───────────────────────────────────────────────────────────

    def _drives(self):
        drives = []
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for i in range(26):
                if bitmask & (1 << i):
                    l = chr(65 + i)
                    dt = ctypes.windll.kernel32.GetDriveTypeW(f"{l}:\\")
                    if dt in (2, 3):
                        fs = ctypes.create_unicode_buffer(32)
                        if ctypes.windll.kernel32.GetVolumeInformationW(f"{l}:\\", None, 0, None, None, None, fs, 32):
                            if fs.value == "NTFS":
                                drives.append(f"{l}:")
        except Exception:
            drives = ["C:"]
        return drives or ["C:"]

    def _check_admin(self):
        try:
            ok = ctypes.windll.shell32.IsUserAnAdmin()
        except:
            ok = False
        if not ok:
            self.status_var.set("⚠ NOT running as Administrator — MFT/Deep/USN scans will fail")

    def _set_status(self, t):
        self.root.after(0, lambda txt=t: self.status_var.set(txt))

    # ── Scan ──────────────────────────────────────────────────────────────

    def _start(self):
        if self.is_scanning:
            return
        drv = self.drive_var.get()
        if not drv:
            messagebox.showerror("Error", "Select a drive.")
            return
        if not any([self.chk_mft.get(), self.chk_deep.get(), self.chk_rb.get(), self.chk_usn.get()]):
            messagebox.showinfo("Info", "Select at least one scan mode.")
            return

        self.is_scanning = True
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.rec_btn.configure(state="disabled")
        self.csv_btn.configure(state="disabled")
        self.tree.delete(*self.tree.get_children())
        self.all_entries = []
        self.filtered_entries = []
        self.prog_var.set(0)

        self.scan_thread = threading.Thread(target=self._scan_work, args=(drv,), daemon=True)
        self.scan_thread.start()

    def _scan_work(self, drv):
        try:
            self.scanner = NTFSScanner(drv)
            self._set_status("Opening volume...")
            self.scanner.open_volume()
            self.scanner.read_volume_data()

            found = []

            def prog(cur, total, n, msg):
                self.prog_var.set((cur / total) * 100 if total else 0)
                self._set_status(msg)

            if self.chk_mft.get() and not self.scanner._cancel:
                self._set_status("MFT Scan...")
                found.extend(self.scanner.scan_mft(progress_callback=prog, include_system=self.chk_sys.get()))

            if self.chk_rb.get() and not self.scanner._cancel:
                self._set_status("Recycle Bin...")
                self.prog_var.set(0)
                found.extend(self.scanner.scan_recycle_bin(progress_callback=prog))

            if self.chk_usn.get() and not self.scanner._cancel:
                self._set_status("USN Journal...")
                self.prog_var.set(0)
                found.extend(self.scanner.scan_usn_journal(progress_callback=prog))

            if self.chk_deep.get() and not self.scanner._cancel:
                self._set_status("Deep Scan (file carving)...")
                self.prog_var.set(0)
                found.extend(self.scanner.scan_deep(progress_callback=prog))

            self.all_entries = found
            self.filtered_entries = found[:]
            self.root.after(0, self._populate)
            self._set_status(f"✅ Complete — {len(found):,} items found")
            self.prog_var.set(100)

        except PermissionError as e:
            msg = str(e)
            self._set_status(f"❌ {msg}")
            self.root.after(0, lambda m=msg: messagebox.showerror("Permission Error", m))
        except Exception as e:
            msg = str(e)
            self._set_status(f"❌ {msg}")
            self.root.after(0, lambda m=msg: messagebox.showerror("Error", m))
            logger.exception("Scan error")
        finally:
            self.is_scanning = False
            self.root.after(0, lambda: self.scan_btn.configure(state="normal"))
            self.root.after(0, lambda: self.stop_btn.configure(state="disabled"))

    def _cancel(self):
        if self.scanner:
            self.scanner.cancel()
        self._set_status("Cancelling...")

    # ── Display ───────────────────────────────────────────────────────────

    def _populate(self):
        types = sorted(set(e.file_type for e in self.all_entries))
        self.type_cb.configure(values=["All"] + types)
        self._insert(self.filtered_entries)

        ts = sum(e.size for e in self.all_entries if e.size)
        rc = sum(1 for e in self.all_entries if e.recoverable)
        by_src = defaultdict(int)
        for e in self.all_entries:
            by_src[e.source] += 1
        sp = " | ".join(f"{k}:{v:,}" for k, v in sorted(by_src.items()))
        self.stats_var.set(f"Total: {len(self.all_entries):,} | Recoverable: {rc:,} | "
                           f"Size: {format_size(ts)} | {sp}")
        if self.all_entries:
            self.rec_btn.configure(state="normal")
            self.csv_btn.configure(state="normal")

    def _insert(self, entries):
        self.tree.delete(*self.tree.get_children())
        src_map = {"MFT": "MFT", "DeepScan": "Carved", "RecycleBin": "Recycle", "USN": "USN Log"}
        for i, e in enumerate(entries):
            mod = e.modified.strftime("%Y-%m-%d %H:%M") if e.modified else "—"
            tag = {"High": "hi", "Medium": "med", "N/A": "dir"}.get(e.confidence, "lo")
            self.tree.insert("", "end", iid=str(i), values=(
                e.filename, e.full_path, format_size(e.size),
                e.file_type, src_map.get(e.source, e.source), mod, e.confidence
            ), tags=(tag,))
        self.tree.tag_configure("hi", foreground=self.C["ok"])
        self.tree.tag_configure("med", foreground=self.C["info"])
        self.tree.tag_configure("lo", foreground=self.C["dim"])
        self.tree.tag_configure("dir", foreground=self.C["warn"])

    def _filter(self):
        txt = self.filt_var.get().lower()
        ty = self.type_var.get()
        sr = self.src_var.get()
        cf = self.conf_var.get()
        self.filtered_entries = [e for e in self.all_entries
                                  if (not txt or txt in e.filename.lower() or txt in e.full_path.lower())
                                  and (ty == "All" or e.file_type == ty)
                                  and (sr == "All" or e.source == sr)
                                  and (cf == "All" or e.confidence == cf)]
        self._insert(self.filtered_entries)
        self.stats_var.set(f"Showing {len(self.filtered_entries):,} of {len(self.all_entries):,}")

    def _sort(self, col):
        rev = getattr(self, f"_sr_{col}", False)
        keys = {
            "size": lambda e: e.size or 0,
            "filename": lambda e: e.filename.lower(),
            "path": lambda e: e.full_path.lower(),
            "type": lambda e: e.file_type,
            "source": lambda e: e.source,
            "modified": lambda e: e.modified or datetime.min,
            "confidence": lambda e: {"High": 3, "Medium": 2, "Low": 1, "N/A": 0}.get(e.confidence, 0),
        }
        if col in keys:
            self.filtered_entries.sort(key=keys[col], reverse=rev)
        setattr(self, f"_sr_{col}", not rev)
        self._insert(self.filtered_entries)

    # ── Preview ───────────────────────────────────────────────────────────

    def _on_sel(self, _):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        if idx >= len(self.filtered_entries):
            return
        e = self.filtered_entries[idx]
        self._show_det(e)
        self._show_hex(e)

    def _show_det(self, e):
        self.det_w.configure(state="normal")
        self.det_w.delete("1.0", "end")
        lines = [
            f"File Name:       {e.filename}",
            f"Full Path:       {e.full_path}",
            f"Size:            {format_size(e.size)} ({e.size:,} bytes)" if e.size else f"Size:            Unknown",
            f"Type:            {e.file_type}",
            f"Directory:       {'Yes' if e.is_directory else 'No'}",
            "",
            "─── Source ─────────────────────────────────────────",
            f"Scan Source:     {e.source}",
            f"MFT Index:       {e.mft_index}",
            f"Parent MFT:      {e.parent_mft_index}",
            f"Recovery:        {e.confidence}",
            f"Recoverable:     {'Yes' if e.recoverable else 'No'}",
        ]
        if e.signature_match:
            lines.append(f"File Signature:  {e.signature_match}")
        if e.data_runs:
            lines.append(f"Data Runs:       {len(e.data_runs)} run(s)")
            for i, (o, c) in enumerate(e.data_runs[:8]):
                lines.append(f"  Run {i}: cluster {o:,} × {c:,} = {format_size(c * 4096)}")
            if len(e.data_runs) > 8:
                lines.append(f"  ... +{len(e.data_runs) - 8} more")
        if e.is_resident:
            lines.append(f"Storage:         Resident (inside MFT record)")
        if e.disk_offset:
            lines.append(f"Disk Offset:     {e.disk_offset:#x} ({e.disk_offset:,})")
        lines += [
            "",
            "─── Timestamps ─────────────────────────────────────",
            f"Created:         {e.created.strftime('%Y-%m-%d %H:%M:%S') if e.created else '—'}",
            f"Modified:        {e.modified.strftime('%Y-%m-%d %H:%M:%S') if e.modified else '—'}",
            f"Accessed:        {e.accessed.strftime('%Y-%m-%d %H:%M:%S') if e.accessed else '—'}",
        ]
        if e.recycle_deleted_time:
            lines.append(f"Recycle Time:    {e.recycle_deleted_time.strftime('%Y-%m-%d %H:%M:%S')}")
        if e.recycle_original_path:
            lines.append(f"Original Path:   {e.recycle_original_path}")
        if e.usn_reason:
            lines.append(f"USN Reason:      {e.usn_reason}")
        if e.md5:
            lines.append(f"MD5 Hash:        {e.md5}")

        self.det_w.insert("1.0", "\n".join(lines))
        self.det_w.configure(state="disabled")

    def _show_hex(self, entry):
        self.hex_w.configure(state="normal")
        self.hex_w.delete("1.0", "end")

        data = None
        mx = 4096
        try:
            if entry.is_resident and entry.resident_data and entry.source != "RecycleBin":
                data = entry.resident_data[:mx]
            elif entry.source == "DeepScan" and entry.disk_offset and self.scanner:
                data = self.scanner._read_at(entry.disk_offset, min(mx, entry.carved_size or mx))
            elif entry.data_runs and self.scanner:
                co, cc = entry.data_runs[0]
                if co > 0:
                    data = self.scanner._read_at(co * self.scanner.bytes_per_cluster,
                                                  min(cc * self.scanner.bytes_per_cluster, mx))
            elif entry.source == "RecycleBin" and entry._recycle_r_path:
                if os.path.isfile(entry._recycle_r_path):
                    with open(entry._recycle_r_path, "rb") as f:
                        data = f.read(mx)
        except Exception as ex:
            self.hex_w.insert("1.0", f"Cannot read: {ex}")
            self.hex_w.configure(state="disabled")
            return

        if not data:
            self.hex_w.insert("1.0", "No preview data available")
            self.hex_w.configure(state="disabled")
            self.prev_info.set("No data")
            return

        sig = detect_file_signature(data)
        self.prev_info.set(f"First {len(data):,} bytes" + (f" | Signature: {sig[0]}" if sig else ""))

        BPL = 16
        lines = []
        for off in range(0, len(data), BPL):
            chunk = data[off:off + BPL]
            hx = " ".join(f"{b:02X}" for b in chunk).ljust(BPL * 3 - 1)
            asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"  {off:08X}  {hx}  │{asc}│")

        self.hex_w.insert("1.0", "\n".join(lines))
        self.hex_w.configure(state="disabled")

    # ── Recovery ──────────────────────────────────────────────────────────

    def _recover(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Info", "Select files to recover.")
            return

        dest = filedialog.askdirectory(title="Choose Recovery Destination (DIFFERENT drive!)")
        if not dest:
            return

        sd = self.drive_var.get()[0].upper()
        dd = os.path.splitdrive(dest)[0][0].upper() if dest else ""
        if sd == dd:
            if not messagebox.askyesno("Warning", "⚠ SAME DRIVE!\nThis may overwrite deleted data.\nContinue?",
                                        icon="warning"):
                return

        if not self.scanner or not self.scanner.handle:
            try:
                self.scanner = NTFSScanner(self.drive_var.get())
                self.scanner.open_volume()
                self.scanner.read_volume_data()
            except Exception as e:
                messagebox.showerror("Error", f"Cannot open volume: {e}")
                return

        base = os.path.join(dest, "FileRescue_Recovered")
        ok_n = fail_n = 0
        results = []

        for iid in sel:
            idx = int(iid)
            if idx >= len(self.filtered_entries):
                continue
            e = self.filtered_entries[idx]

            if self.paths_var.get() and e.full_path:
                rel = e.full_path
                if len(rel) >= 2 and rel[1] == ":":
                    rel = rel[2:]
                out = os.path.join(base, rel.lstrip("\\"))
            else:
                out = os.path.join(base, e.filename)

            b, x = os.path.splitext(out)
            c = 1
            while os.path.exists(out):
                out = f"{b}_{c}{x}"
                c += 1

            ok, msg, md5 = self.scanner.recover_file(e, out, verify=self.verify_var.get())
            if ok:
                ok_n += 1
                e.md5 = md5
                h = f" [MD5:{md5}]" if md5 else ""
                results.append(f"✅ {e.filename}: {msg}{h}")
            else:
                fail_n += 1
                results.append(f"❌ {e.filename}: {msg}")

        summary = (f"Recovery Complete\n\n✅ Succeeded: {ok_n}\n❌ Failed: {fail_n}\n\n"
                    f"📁 {base}\n\n" + "\n".join(results[:30]))
        if len(results) > 30:
            summary += f"\n... +{len(results) - 30} more"
        messagebox.showinfo("Results", summary)

    # ── Export CSV ────────────────────────────────────────────────────────

    def _csv(self):
        if not self.filtered_entries:
            messagebox.showinfo("Info", "No results to export.")
            return
        fp = filedialog.asksaveasfilename(
            title="Export CSV", defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile=f"FileRescue_{self.drive_var.get()[0]}_{datetime.now():%Y%m%d_%H%M%S}.csv")
        if not fp:
            return
        try:
            with open(fp, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["Filename", "Path", "Size", "Type", "Source", "Confidence",
                            "Directory", "Created", "Modified", "Accessed",
                            "MFT Index", "Recoverable", "Signature", "Data Runs", "USN Reason", "MD5"])
                for e in self.filtered_entries:
                    w.writerow([e.filename, e.full_path, e.size, e.file_type, e.source,
                                e.confidence, e.is_directory,
                                e.created.isoformat() if e.created else "",
                                e.modified.isoformat() if e.modified else "",
                                e.accessed.isoformat() if e.accessed else "",
                                e.mft_index, e.recoverable, e.signature_match,
                                len(e.data_runs), e.usn_reason, e.md5])
            messagebox.showinfo("Export", f"Exported {len(self.filtered_entries):,} entries to:\n{fp}")
        except Exception as e:
            messagebox.showerror("Error", f"Export failed: {e}")

    # ── Context Menu ──────────────────────────────────────────────────────

    def _sel_all(self):
        self.tree.selection_set(self.tree.get_children())

    def _sel_rec(self):
        items = [iid for iid in self.tree.get_children()
                 if int(iid) < len(self.filtered_entries) and self.filtered_entries[int(iid)].recoverable]
        self.tree.selection_set(items)

    def _cp_path(self):
        sel = self.tree.selection()
        if sel:
            i = int(sel[0])
            if i < len(self.filtered_entries):
                self.root.clipboard_clear()
                self.root.clipboard_append(self.filtered_entries[i].full_path)

    def _cp_name(self):
        sel = self.tree.selection()
        if sel:
            i = int(sel[0])
            if i < len(self.filtered_entries):
                self.root.clipboard_clear()
                self.root.clipboard_append(self.filtered_entries[i].filename)

    def _show_ctx(self, event):
        try:
            self.ctx.tk_popup(event.x_root, event.y_root)
        finally:
            self.ctx.grab_release()

    def run(self):
        self.root.mainloop()


# ── Entry Point ───────────────────────────────────────────────────────────

def main():
    if sys.platform != "win32":
        print("ERROR: FileRescue only works on Windows (NTFS).")
        sys.exit(1)
    app = FileRescueApp()
    app.run()

if __name__ == "__main__":
    main()
