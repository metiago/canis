# CANIS Operational Recovery Runbook

CANIS does not support automatic failover or distributed recovery. If startup fails or data is corrupted, follow this manual recovery process to restore a verified `db.dat` and matching `CANIS_SECRET_KEY` pair. See the [master key guide](master-key.md) for key format/permission rules and the [threat model](threat-model.md) for host security assumptions.

## 1. Database recovery steps

1. **Isolate and log:** Stop CANIS (which closes the store and zeroizes active off-heap private key segments) and block incoming application traffic. Note the working directory, `CANIS_SECRET_KEY` path, `CANIS_BACKUP_DIR`, exact error message, and failure timestamp.
2. **Preserve current state:** Before modifying anything, copy `db.dat`, `master.key`, any `db.dat.canis-recovery` file, `CANIS_BACKUP_DIR` snapshots, and relevant logs to secure, restricted storage. Keep the database and key in separate locations.
3. **Fix the root cause:** Check disk availability, storage mounts, path changes, recent deployments, interrupted writes, file ownership/permissions, and accidental key changes before restarting.
4. **Select a matching backup pair:** Locate a verified encrypted database (from `CANIS_BACKUP_DIR` or off-host backups) and the exact `master.key` used to encrypt it. A key file with valid permissions and formatting may still be the wrong key for that database.
5. **Restore files:** Place the verified `db.dat` and `master.key` into their configured paths with strict permissions (`0600`/`0700` on POSIX). Move any `db.dat.canis-recovery` file out of the live directory (after backing it up)—CANIS refuses to start while it exists. Never run `--init-db` to bypass a missing database.
6. **Verify before reopening traffic:** Start CANIS with external traffic still blocked. On startup, CANIS decrypts `db.dat`, validates every stored RSA key pair, loads private keys into off-heap `MemorySegment` storage, and zeroes transient deserialization buffers. Using the official client, decrypt an **existing test envelope** created before the incident and confirm the plaintext matches its expected value. Only re-enable application traffic after decryption succeeds.

## 2. Missing `db.dat`, automatic snapshots & `.canis-recovery` files

* **Never use `--init-db` for recovery:** `--init-db` creates an empty database and cannot recover existing keys or decrypt old envelopes.
* **Handling `db.dat.canis-recovery`:** During writes, CANIS moves the previous `db.dat` to `db.dat.canis-recovery` before moving the staged file into place. If a crash interrupts a write, `db.dat.canis-recovery` likely holds the last valid committed state. Back it up, pair it with its matching `master.key`, and follow the recovery steps above. If no valid pair exists, encrypted envelopes cannot be recovered.
* **Using automatic snapshots:** If `db.dat` is lost or corrupted, check `CANIS_BACKUP_DIR` (default: `./backups`) for the latest `db-<epochMillis>-<seq>.dat` snapshot, pair it with its matching `master.key`, and restore it using the recovery steps above.
* **Deleted keys & historical snapshots:** Deleting a key via `|del` removes it from the active store and immediately zeroizes its off-heap memory segment, but prior snapshots in `CANIS_BACKUP_DIR` or external backups retain the key as of when they were written.

## 3. Filesystem requirements & crash testing

* **Same-filesystem requirement:** Keep `db.dat`, staged temp files, and `db.dat.canis-recovery` in the same directory on a single filesystem that supports atomic same-directory renames. CANIS syncs (`force(true)` / `fsync`) staged database files before atomic rename to `db.dat`, while backup snapshots in `CANIS_BACKUP_DIR` are created directly under unique filenames (`db-<epochMillis>-<seq>.dat`) with `CREATE_NEW` and synced via `force(true)` / `fsync` (no temp-file rename inside the backup directory). CANIS does not sync directory metadata across file creation or rename steps.
* **Append-only backups (optional):** For extra protection against accidental deletion, set `CANIS_BACKUP_RETENTION=0` and apply `chattr +a` (Linux) on `CANIS_BACKUP_DIR` so CANIS can write new snapshots directly via `CREATE_NEW` + `force(true)` without renaming, deleting, or overwriting existing ones.
* **Validating new storage layouts:** Before deploying to a new filesystem or mount setup, test sudden power-loss behavior (e.g., VM hard-off) on a disposable instance with identical storage settings:
  1. Snapshot the disk before inspecting files after the simulated crash.
  2. Verify that startup and `--init-db` block if a `.canis-recovery` file is left behind.
  3. Restore the database/key pair and confirm both pre-existing envelopes decrypt and recently committed keys survive.
  4. Document the OS, filesystem, mount options, and storage layout. Keep off-host backups of `db.dat` and `master.key` even on validated layouts.
