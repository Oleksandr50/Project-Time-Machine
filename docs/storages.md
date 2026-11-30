# Storage destinations and portable metadata transfer

Available in 0.7.8. Folder backup/restore and encrypted metadata transfer were tested
in isolated installations. Physical SMB/USB, ARM64 and Raspberry Pi acceptance tests
remain pending; these are validation limits, not claims of completed hardware testing.

## Storage settings

Sign in as an administrator and open Storages in the main menu (also linked from Settings). Project `allowed_roots`
remain the source access boundary. Storage roots are a separate administrator-only
allowlist in the local registry; adding `/mnt` here does not authorize reading
projects from `/mnt`. Choose Add storage → Server folder, authorize an existing storage root, then browse
and select a folder under it. Save and test verifies access before reporting success. Registration follows no symbolic links and rejects overlaps with projects,
configuration, databases, temporary files and application code. A managed
`ProjectTimeMachine` directory is created on the destination without changing the
permissions of existing data. From 0.7.9, destination folders and archives use the
filesystem access permissions; POSIX 0700/0600 or ownership by the service account
are not prerequisites. This supports existing CIFS mounts with fixed mode/UID
mappings. PTM checks real write/read/delete operations, mount identity and integrity.
Folder ACLs determine who can read stored copies; enable backup encryption when
confidentiality from other folder users is needed. Local keys, credentials and
restore staging retain their private permission checks. Test verifies write, fsync, read and deletion of a
random temporary file. The settings page shows availability and free space.

Saved destinations appear in manual backup and backup schedule forms. Existing
schedules retain the original default destination. SQLite remains on local disk.
New archive records store the storage ID and a relative path; legacy absolute
archive records remain supported. Offline storage appears as “Connect the storage”.

## Optional system mount service

The ordinary web account has no mount privileges. A separate root-owned service
accepts a limited protocol from one configured local UID over a private Unix
socket. Installing it is an explicit server administration action, separate from
the ordinary unprivileged application installer:

```sh
sudo apt install cifs-utils util-linux
sudo sh ./scripts/install_mount_broker.sh
```

Run these commands from an extracted, reviewed release package as the account
that runs PTM. They install only the PTM mount broker. Its source uses Python's
standard library; no binary Python wheels or architecture-specific system calls
are needed. ARM64/Raspberry Pi hardware validation remains pending.

SMB credentials are root-owned 0600 files under `/var/lib/ptm-mount-<uid>/`.
Neither passwords nor arbitrary shell commands are passed in process arguments.
The socket is `/run/ptm-mount-<uid>.sock`. Dedicated mount points live under
`/mnt/ptm-mount-<uid>/`; unmounted directories are root-owned and mode 000.
The service is enabled for boot; mount configurations and credentials persist.
It reconnects on demand, rather than assuming a mount directory is a volume.
The helper deliberately shares the host mount namespace: systemd filesystem
namespace hardening would hide its mounts from the application.

Enter `//nas/share` or a UNC path, a name, username, password, optional domain,
and an optional existing subfolder. Only SMB 3.1.1 is currently requested.
Use Edit on the saved storage after disconnecting it to replace its settings;
the storage ID is retained internally to preserve archive references. Editing USB
settings keeps the selected volume UUID and does not select another attached disk. Passwords must be entered again after import.
USB discovery lists only UUID-bearing USB partitions, excluding disks containing
system mounts. No formatting or permission changes on existing volumes occur.
An ext4/XFS volume must already contain a folder writable by the PTM account;
PTM does not take ownership of its data. FAT/exFAT are mounted with a private
uid/gid mapping. Only listed filesystems are mountable; unsupported or read-only
volumes fail explicitly. No USB disk power-off command is issued; safe disconnect
unmounts the partition after all PTM leases are released.

## Publication and failures

The selected mount is identified by the mount table and open directory descriptor;
USB volumes additionally use their UUID and current device identity. Each write
operation holds its mount lease. Directory descriptors keep writes off any local
replacement directory. The archive is written as `.pending-*`, fully verified,
then published with Linux `renameat2(RENAME_NOREPLACE)` on external storage.
Filesystems lacking that operation fail closed. This supports destinations without
hard links. Interrupted/orphan files never become successful SQLite records.
Incremental dependencies can span storages; restore requires all referenced
volumes. Individual external archives use the existing confirmation and dependency
checks and deletion journal. Project deletion is blocked while it still has
external archives: remove those explicitly, children before incremental parents,
before deleting the disconnected project. This prevents untracked orphan archives.

## Encrypted export/import

Export uses SQLite Backup API with explicit read transactions, including committed
WAL records. It excludes live sessions and SMB passwords. It contains users,
project registration, project history, schedules and storage metadata. It refuses
active/queued jobs and unresolved restores and takes project locks while copying.

The `.ptmx` format encrypts the entire ZIP_STORED payload (including filenames and
manifest) with the existing streaming AES-256-GCM implementation. The password
derives a 256-bit key using scrypt (`N=131072`, `r=8`, `p=1`, random 16-byte salt).
The fixed header is authenticated as additional data. No password is stored in
the archive. This is the PTM format, not 7z or ZipCrypto. Plaintext staging is
private and removed after use. Scrypt needs approximately 128 MiB of memory.

Project archives, CAS content and encryption keys are **not included**. The
encrypted manifest explicitly lists separate archives and flags the excluded
components. Transfer those files separately; without the original encryption
keys, encrypted project archives cannot be restored.

Open Settings → Time Machine data transfer → Export to create an export.
On the target server register a storage containing it, then open the Import tab,
enter its `exports/<id>.ptmx` relative path and password, and review the project
and storage mappings. All authentication, manifest checks, paths, versions and
SQLite integrity checks run before replacement. Enter `IMPORT` and re-enter
administrator and export passwords to confirm. The managed installation stops
only its own process, creates a verified local checkpoint, imports, and restarts.
Sign in with an exported account. Re-authorize storage roots and reconnect SMB;
imported storage entries are initially disabled. Local archive paths below the
old backup root are remapped to the target backup root. External legacy paths
require separate archive-root configuration.

An interrupted import blocks startup. With the application stopped, explicit
recovery is available through:

```sh
"$HOME/ProjectTimeMachine/bin/ptm" stop
"$HOME/ProjectTimeMachine/bin/ptm" recover-import ROLLBACK
"$HOME/ProjectTimeMachine/bin/ptm" start
```

The verified pre-import checkpoint is retained. A failed ordinary import restores
it immediately. No import writes into project source directories.

## Ubuntu upgrade and rollback boundary

Before updating a working installation, confirm no queued/running jobs or pending restore recovery,
record `readlink -f "$HOME/ProjectTimeMachine/current"`, stop the selected instance,
run its `backup-state`, and save its configuration, keys, installation marker and
manager scripts in a private checkpoint. Keep project archives in place.

Extract the 0.7.8 installer and use the existing updater:

```sh
"$HOME/ProjectTimeMachine/bin/ptm" update /absolute/path/to/accepted/package
```

An interrupted update uses `recover-update`; it does not roll back a completed
update. A completed update requires stopping PTM, restoring the verified database
checkpoint with the matching release's maintenance recovery, reactivating the
recorded old release and restoring its manager scripts before restart. Never run
a release expecting older schemas against registry v6/history v5. Do not restore
production projects as part of upgrade testing.
