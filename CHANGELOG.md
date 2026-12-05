## v1.2.2

- Fixed: the Windows exe was built without the cryptography package, so Create Baseline failed with "The cryptography package is required in v1.2". build_exe.bat now bundles cryptography with --collect-all cryptography for both exes, checks cryptography is installed before building, and checks both exes were actually built.
- Fixed: error dialogs now show errors as errors, with the full reason, not just a warning.
- Fixed: watching the app folder itself now warns you to pick a different folder, for example C:\fim-test.
- Fixed: count boxes on the Overview page now show numbers clearly in light and dark mode.

# Changelog

## 1.2.1

Fixes for the blurry GUI and for Create Baseline failing on Windows.

### What changed

- The GUI is sharp on Windows now. It tells Windows it is DPI
  aware before the window opens, scales text to the real display
  DPI, and the exe ships with a PerMonitorV2 manifest, so it no
  longer gets bitmap-scaled blurry at 125% or 150%.
- Create Baseline no longer fails on the first locked file. The
  GUI lists the files it could not read by name and still creates
  the baseline without them, instead of stopping with a bare
  error. The CLI stays strict: `fim init` still fails on an
  unreadable file, so nothing is silently left out there.
- The app no longer scans its own output. When the watched folder
  contains the baseline, logs, reports, dist, build, venv or
  cache folders, those are skipped. Before this, a baseline made
  inside the watched folder was reported as ADDED on the very
  next verify, because baseline.json and baseline.db did not
  exist when the scan ran.
- Errors in the GUI show the full message now, and the full error
  is written to fim.log, instead of a short "Error:" in the
  status bar.
- build_exe.bat uses PyInstaller 6.21 or newer with
  `python -m PyInstaller`, so it works on Python 3.14/3.15 too.

### What breaks

Nothing. Same commands, flags, exit codes and config as 1.2.0.


## 1.2.0

Version 1.2.0 builds on 1.1.0. Nothing from 1.1 was removed.

### What changed

- Incomplete scans are honest now. If a file cannot be hashed,
  verify says INCOMPLETE, lists the unreadable files, and exits
  with code 2 instead of reporting "No changes detected". Init
  fails the same way instead of writing a partial baseline. The
  monitor alerts on a failed scan instead of just logging it.
- Real encryption. Both `baseline.json` and `baseline.db` are now
  encrypted with AES-256-GCM (from the `cryptography` package),
  with a separate key derived per baseline with HKDF. The old
  home-made stream cipher is only kept to read old baselines;
  new baselines never use it.
- Baseline protection and privacy. Update checks the old baseline
  before rebuilding it, and the GUI asks before overwriting one.
  Status and history check the baseline first too. Logs and
  reports use folder names, never absolute paths, and never log
  your username or local timezone. Update checks are off by
  default now, and they do not send the version in the User-Agent.
- Verified update checker and small hardening. A download link is
  only shown when the release also publishes a SHA256SUMS file.
  Atomic writes use a unique temp file and fsync the directory,
  the key file is created without a race, CSV reports are written
  atomically with formula injection escaped, and `alerts.log`
  rotates instead of growing forever.
- A cleaner GUI. Same Tkinter window, but with a sidebar
  (Overview / Scan / Monitor / History / Settings), a big status
  card (Protected / Changes found / Incomplete), a progress bar
  and a working Cancel button, and a search/filter on the file
  list. Scans still run in a background thread.

### What breaks

Nothing should break. The CLI commands, flags, exit codes
(0 = clean, 1 = changes, 2 = error) and config fields are the
same as in 1.1, except `check_for_updates` now defaults to
`false` instead of `true`.

### How to migrate from 1.1

1. Install the new dependency: `pip install -r requirements.txt`
   (this adds `cryptography`).
2. Run `verify` as normal. A 1.0 or 1.1 baseline still loads.
3. Run `update --force` (or init, or rotate-key) once, and the
   baseline is re-written in the AES-256-GCM format. The old
   format is never deleted silently; it is replaced only by a
   command you run yourself.
4. If you use the GUI, the layout has changed (sidebar instead
   of one long button row), but every button does the same thing.

## 1.1.0

See README.md, "What is new in v1.1".

## 1.0.0

First release: SHA-256 baseline, verify, monitor, signed baseline.
