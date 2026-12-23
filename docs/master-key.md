# CANIS Master Key & Database Setup

`CANIS_SECRET_KEY` must point to a **file path** containing a Base64-encoded AES key (16, 24, or 32 bytes)—not the raw key string itself. CANIS validates this file before accepting connections and refuses to start if the key or database is missing, invalid, or has loose permissions.

## 1. Create and protect the key

Run the following commands as the user that will execute the CANIS service:

```sh
install -d -m 700 /secure/canis
umask 077
openssl rand -base64 16 > /secure/canis/master.key
chmod 600 /secure/canis/master.key
export CANIS_SECRET_KEY=/secure/canis/master.key
```

### Key requirements
* **POSIX permissions:** The key file must be `0600` and its immediate parent directory `0700`, both owned by the CANIS service account.
* **Windows ACLs:** The service account must own the file. Restrict access solely to the service account, `NT AUTHORITY\SYSTEM`, and `BUILTIN\Administrators`, and deny write/delete/permission changes on the parent directory to untrusted users.
* **File format:** Must be a regular file (no symlinks; CANIS reads with `NOFOLLOW_LINKS`), max 256 bytes, encoded in ASCII or UTF-8 without a BOM. Only line breaks are allowed as whitespace.
* **Path safety:** Ensure ancestor directories cannot be modified by untrusted users. Never commit keys to source control, bake them into container images, pass them via CLI flags, or store them in the database backup directory.

## 2. Initialize the database

With the server stopped, run from your working directory:

```sh
java -jar server/target/canis-jar-with-dependencies.jar --init-db
```

This creates `db.dat` in your current working directory and will not overwrite existing files. Keep this directory restricted to the service account.

## 3. Automatic backups

On every write (`|set` or `|del`), CANIS writes a new encrypted snapshot (`db-<epochMillis>-<seq>.dat`, `0600` on POSIX) directly into `CANIS_BACKUP_DIR` using `CREATE_NEW` and `fsync` (`force(true)`) before atomically swapping the active `db.dat`. Writing directly to a unique filename without a temporary-file rename allows `CANIS_BACKUP_DIR` to work with append-only directories (`chattr +a`). If a backup write fails, the operation aborts so no key is created or modified without a backup.

* **`CANIS_BACKUP_DIR`:** Directory for automatic snapshots. Defaults to `./backups` next to `db.dat` (created with `0700` on POSIX). Must be a regular directory (no symlinks) owned by the CANIS service user with `0700` permissions, and cannot be the same directory as `CANIS_SECRET_KEY`. Set to `disabled` to turn off automatic backups.
* **`CANIS_BACKUP_RETENTION`:** Number of snapshots to keep (default: `20`). Set to `0` to disable deletion for append-only setups (e.g., Linux `chattr +a`).

## 4. Operational rules & limits

* **Off-heap key storage & zeroization:** Active RSA private keys are stored in off-heap native `MemorySegment` buffers (`OffHeapSecret`), serialized through confined off-heap buffers that are deterministically zeroed after encryption, and explicitly zeroized and released on deletion (`|del`) or server shutdown. See the [threat model](threat-model.md) for heap-exposure boundaries.
* **256 MiB size cap:** Every write hashes the entire database to detect tampering, so larger files increase write latency.
* **Key rotation:** Never replace `master.key` in place without re-encrypting `db.dat` first, or your data becomes unreadable. A server restart is required to pick up a new key.
* **Lost databases:** Never run `--init-db` to recover a missing database—it creates an empty file without verifying the key. Restore a matching `db.dat` (from `CANIS_BACKUP_DIR` or external backups) and `master.key` pair instead.
* **Crash recovery:** Writes swap `db.dat` via a temporary `.canis-recovery` file. If a crash leaves `.canis-recovery` behind, startup blocks until you inspect the files and manually restore the valid database. See the [operational recovery runbook](operational-recovery.md#3-filesystem-requirements--crash-testing) for details.
* **Startup errors:** Failures like `missing_file`, `unsafe_permissions`, `invalid_format`, or `unreadable_file` indicate a bad path or permission mismatch on the key file. For corrupted databases, follow the [operational recovery runbook](operational-recovery.md) and review the [threat model](threat-model.md) for deployment boundaries.
