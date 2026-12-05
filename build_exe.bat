@echo off
REM Build Windows .exe files with PyInstaller. Run this on Windows 11,
REM in the project folder, with the venv activated.
REM Output: dist\FileIntegrityMonitor.exe (GUI) and dist\fim.exe (CLI).
REM The .exe files keep their baseline, logs and reports next to the
REM .exe, not in a temp folder (see get_project_root in fim_core.py).
REM Note: PyInstaller is not pinned to 6.10.0. That version needs
REM Python <3.14, and newer Python (3.14/3.15) cannot install it.
REM Call it as "python -m PyInstaller", not plain "pyinstaller",
REM so it works even when the Scripts folder is not on PATH.

pip install "pyinstaller>=6.21.0" pystray Pillow "cryptography>=42.0"
python -m PyInstaller --noconfirm --clean --onefile --windowed --name FileIntegrityMonitor --manifest FileIntegrityMonitor.exe.manifest --add-data "config.json;." --collect-all pystray --hidden-import PIL fim_gui.py
python -m PyInstaller --noconfirm --clean --onefile --name fim --add-data "config.json;." fim.py
REM Note: the Windows .exe was not built on Linux and is not claimed
REM to have been built here. Build it on Windows 11 with this script.

echo.
echo Built:
echo   dist\FileIntegrityMonitor.exe
echo   dist\fim.exe
echo Test them in a copy of a test folder before uploading to GitHub Releases.
pause
