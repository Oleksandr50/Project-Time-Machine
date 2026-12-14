# Publication checks — 0.7.10

Author and copyright holder: Oleksandr, © 2026 Oleksandr.
Public contact: omtimemachineom@gmail.com.

The Project Time Machine Non-Commercial License 1.0, attribution and original
third-party notices are retained. Dependency pins and the third-party inventory
are unchanged; no binary dependencies, virtual environments or OS images are bundled.

The public source inventory is defined by `app/release.py`. Build the Linux installer
with `python -B scripts/build_linux_installer.py --output /absolute/output`.
The output directory must not already exist. The manifest records each payload
file's SHA-256; rebuilding the same source is deterministic. Runtime code must
match the checked source, and attribution/license files must match byte for byte.
Documentation changes require rebuilding the installer.

Before publishing, run the public tests, installation verification, whitespace
check, and `python -B scripts/build_release.py --scan . --history`. Review local
Markdown links and ensure the package has no user databases, archives, keys,
credentials, logs or private checkpoints. Secret-pattern scanning is heuristic;
it does not establish that every possible secret format is recognizable.

GitHub Actions checks Python 3.11, 3.12 and 3.13 and Ubuntu 24.04 ARM64 / Python 3.12 plus executable mocked PowerShell
scenarios. Publish the version tag and Release only after the commit's checks pass.
Upload the Linux archive and SHA256SUMS, then verify the downloaded asset hash.
Keep previous releases unchanged. Ubuntu 24.04 ARM64 on Raspberry Pi 5 (kernel 6.8.0-1068-raspi, Python 3.12.3)
passed the recorded hardware acceptance. Raspberry Pi OS, physical SMB/NAS/USB
and real Windows are not covered by that Pi run; do not describe mocked checks as those tests.

Commercial use requires prior written permission. Keep third-party review current
when dependency pins change; third-party components retain their own license terms.
