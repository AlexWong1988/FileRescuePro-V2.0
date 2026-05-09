# 🔍 FileRescue — Portable Deleted File & Folder Recovery Tool

**Version:** 1.0.0  
**Platform:** Windows 10 / 11 (NTFS volumes only)  
**License:** Free for personal and professional use

---

## What It Does

FileRescue scans your NTFS hard drive's **Master File Table (MFT)** — the internal index that Windows uses to track every file — and finds entries marked as deleted. It then attempts to recover those files by reading their original disk clusters.

### Key Features

- **Deep MFT Scan** — reads raw disk sectors to find deleted file and folder records
- **Path Reconstruction** — rebuilds the original folder path for each deleted item
- **Smart Recovery** — recovers both resident data (small files stored inside MFT) and non-resident data (normal files with data clusters)
- **Filtering & Sorting** — filter by filename, file type, or sort by any column
- **Recovery Status** — color-coded indicators showing recovery likelihood
- **Portable** — single .exe file, no installation required
- **Dark Theme GUI** — clean, modern interface

---

## How to Use

### Quick Start

1. **Run as Administrator** — Right-click `FileRescue.exe` → "Run as administrator"
2. **Select Drive** — Choose the NTFS drive to scan (e.g., `C:`)
3. **Click "Start Scan"** — Wait for the MFT scan to complete
4. **Review Results** — Browse deleted files, use filters to find what you need
5. **Recover** — Select files → click "Recover Selected" → choose a destination

### ⚠ Critical Rules

| Rule | Why |
|------|-----|
| **Run as Administrator** | Raw disk access requires elevated privileges |
| **Don't save to the same drive** | Writing to the scanned drive may overwrite the deleted data |
| **Act fast** | The longer you wait, the more likely clusters are rewritten |
| **Don't install new software on the target drive** | Installations write data that may overwrite deleted files |

### Recovery Status Colors

| Color | Status | Meaning |
|-------|--------|---------|
| 🟢 Green | Likely | Data runs found — good chance of recovery |
| 🟡 Yellow | Folder | Directory entry (no file data to recover) |
| ⚪ Gray | Low | No data run info — file may be unrecoverable |

---

## Building from Source

### Prerequisites

- Python 3.10 or newer ([python.org](https://python.org))
- Windows 10/11

### Build Steps

```cmd
# Clone or download the project files
cd undelete_tool

# Run the build script
build.bat
```

The portable `FileRescue.exe` will be created in the `dist/` folder.

### Manual Build (alternative)

```cmd
pip install pyinstaller
pyinstaller --onefile --windowed --name FileRescue --uac-admin undelete.py
```

### Run Without Building

```cmd
# Run directly with Python (must be admin)
python undelete.py
```

---

## How It Works (Technical)

1. **Volume Access** — Opens the raw NTFS volume via `CreateFileW("\\.\C:")` using Windows API
2. **Volume Metadata** — Queries `FSCTL_GET_NTFS_VOLUME_DATA` to get MFT location, sector size, cluster size, and record size
3. **MFT Scan** — Reads every MFT record sequentially:
   - Validates `FILE` signature and applies fixup arrays
   - Checks the "in use" flag — cleared = deleted
   - Parses `$FILE_NAME` attributes for name, timestamps, and parent reference
   - Parses `$DATA` attributes for data run locations (non-resident) or inline data (resident)
4. **Path Resolution** — Builds a directory map from active MFT entries, then chains parent references to reconstruct full paths
5. **Recovery** — Reads clusters from the data run list and writes them to the destination file

### Limitations

- **NTFS only** — FAT32, exFAT, ReFS are not supported
- **Overwritten clusters** — If Windows has reused the disk space, the file content is gone
- **Fragmented MFT** — Extremely fragmented MFTs may cause partial scans
- **Encrypted files** — EFS-encrypted files will recover as encrypted blobs
- **Compressed files** — NTFS-compressed files may not decompress correctly

---

## Project Structure

```
undelete_tool/
├── undelete.py      # Main application (GUI + NTFS scanner + recovery)
├── build.bat        # One-click build script for portable .exe
└── README.md        # This file
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| "Access denied" error | Right-click → Run as administrator |
| No drives shown | Only NTFS fixed/removable drives are listed |
| 0 deleted files found | Drive may have been formatted or trimmed (SSD) |
| Recovered file is corrupted | Clusters were overwritten — data is unrecoverable |
| Scan is slow | Large drives with millions of files take longer; SSDs are faster |
| Antivirus blocks the .exe | PyInstaller executables sometimes trigger false positives — add an exception |

---

## Tips for Maximum Recovery

1. **Stop using the drive immediately** after accidental deletion
2. **Boot from a USB** if recovering from the system drive (C:)
3. **Recover to an external drive** — never to the same volume
4. **SSD TRIM** — on SSDs, TRIM may erase data within seconds of deletion; recovery chance is lower
5. **Check the Recycle Bin first** — it's simpler!
