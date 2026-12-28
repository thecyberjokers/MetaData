# 🃏 JokerMetadata

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94)
![License](https://img.shields.io/badge/License-MIT-green)

A hacker-style command-line metadata extractor for Kali Linux. Give it a file or folder path and it shows the metadata it can find.

## Features

- File system details: size, permissions, owner, timestamps
- MD5, SHA1 and SHA256 hashes
- File type detection by magic bytes
- Image EXIF data and GPS location with a map link
- PDF properties and author details
- Office and OpenDocument properties, with a VBA macro warning
- Audio and video stream details and tags
- Deep scan through ExifTool, if installed
- Folder scan, interactive mode and JSON report

## Supported formats

| Category | Extensions |
|---|---|
| Images | jpg, jpeg, png, gif, bmp, tif, tiff, webp |
| Documents | pdf, docx, xlsx, pptx, odt, ods, odp |
| Audio | mp3, wav, flac, ogg, m4a, aac |
| Video | mp4, mkv, mov, avi, webm |

Other files still get file system details and hashes.

## Installation

```bash
git clone https://github.com/thecyberjokers/JokerMetadata.git
cd JokerMetadata
sudo apt install python3-venv libimage-exiftool-perl ffmpeg
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 jokermetadata.py                              # interactive mode
python3 jokermetadata.py photo.jpg                    # single file
python3 jokermetadata.py ~/Documents                  # whole folder
python3 jokermetadata.py photo.jpg -o report.json     # save JSON report
python3 jokermetadata.py --help
```

In interactive mode, type or drag and drop a path. Type `exit` to quit.

## Ethical disclaimer

This tool is for education, digital forensics and authorised security testing only. Analyse only files you own or have permission to examine. Metadata can expose personal details such as location. Do not use it to track, harass or profile anyone. You are responsible for following the laws that apply to you. The author is not liable for misuse.

## License

Released under the [MIT License](LICENSE).
