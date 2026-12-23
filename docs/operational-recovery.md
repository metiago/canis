<<<<<<< Updated upstream
# CANIS operational recovery runbook

CANIS is an internal service on organization-managed infrastructure. Recovery is an
operator-controlled process. CANIS provides no automatic failover, distributed recovery, or
cloud-KMS-style replication. Use the [master-key guide](master-key.md) for key-file validation
details and the [threat model](threat-model.md) for the trusted-host assumptions.

## Database recovery

1. Stop CANIS and keep application traffic away from the recovery instance. Record the working
   directory, `CANIS_SECRET_KEY` path, observed error, and time of failure.
2. Preserve the current `db.dat`, master-key file, any `db.dat.canis-recovery`, relevant logs,
   and backup metadata in protected storage before changing live paths. Keep the database and
   key under separate restricted access controls. Do not overwrite or discard a recovery
   candidate during investigation.
3. Determine the root cause: check storage availability and path changes, recent deployments,
   interrupted writes, file ownership and permissions, and master-key replacement. Resolve the
   underlying fault before restarting.
4. Identify a valid encrypted database and its matching master-key file from verified backups
   or preserved recovery candidates. Check their provenance and restore point. A key file that
   passes format and permission checks is not necessarily the key that encrypted the database.
5. Restore the verified pair to the intended working directory and configured key path with the
   required ownership and access settings. Preserve any live `db.dat.canis-recovery` first, then
   move it out of the live database directory: CANIS refuses startup while it exists there.
   Never combine a database with an unrelated key or initialize an empty database as a shortcut.
6. Start CANIS with application traffic still restricted. Confirm that startup accepts and
   authenticates the database. Through the official client, decrypt an **existing encrypted test
   envelope** created before the incident and compare the recovered plaintext with its known
   expected value. Only after that succeeds should operators return the service to normal traffic.
   If validation fails, stop the service and investigate the pair; do not treat startup alone as
   proof of recovery.

## Missing database

Normal startup rejects a missing `db.dat`. `--init-db` is for a genuinely new installation:
it creates an empty database and cannot recover stored service keys or make existing envelopes
decryptable. Do not use it to recover a missing database, even if the master-key file remains.

Investigate `db.dat.canis-recovery` when `db.dat` is missing after an interrupted write, or when
startup reports recovery required and the recovery file exists. During a write, CANIS moves the
previous database to that path before moving the new one into place. The recovery file may be a
candidate for the previous committed state, not proof that it is current or valid. Preserve it,
establish its matching key, and follow the database recovery sequence above. If no valid pair is
available, existing encrypted envelopes cannot be recovered through CANIS.

## Filesystem requirements and crash validation

Keep `db.dat`, its temporary files, and `db.dat.canis-recovery` in one directory on one
filesystem. The filesystem must support same-directory atomic moves and access controls that
protect the database and master key. CANIS forces staged file contents before replacement. It
does not force directory metadata, and the two moves are not one atomic transaction. A successful
CI run checks normal filesystem behavior; it cannot prove what survives a sudden power loss.

Before accepting a new filesystem or deployment layout, validate sudden-loss behavior on a
disposable VM with the same mount and storage configuration. Preserve a disk image before
inspecting candidates. Record the OS, filesystem, mount or volume options, storage
configuration, surviving paths, whether an existing encrypted envelope still decrypts, and
whether an acknowledged new key survives. Normal startup and `--init-db` must refuse an
unresolved recovery file. Restore a verified database with its matching master key using the
procedure above before returning to service. The repository no longer includes a test hook for
pausing a write at a chosen replacement step.

Treat a layout as unvalidated until all three sudden-loss stages pass on that layout. Keep
protected backups of both the database and matching key even after validation. A VM hard-off
models sudden guest loss; deployments requiring physical host or storage power-loss guarantees
must validate those separately.
=======
# Operational Recovery Runbook

CANIS does not perform automatic failover or self-healing. Recovery requires operator intervention to restore a verified `db.dat` and matching `CANIS_SECRET_KEY` pair. See the [master-key guide](master-key.md) for key permissions and the [threat model](threat-model.md) for host assumptions.

## 1. Database Recovery Procedure

1. **Isolate & record:** Stop CANIS and block client traffic. Note the working directory, `CANIS_SECRET_KEY` path, `CANIS_BACKUP_DIR`, and error message.
2. **Preserve evidence:** Copy the current `db.dat`, `db.dat.canis-recovery` (if present), `CANIS_BACKUP_DIR` snapshots, `master.key`, and logs to a separate restricted location before modifying live files.
3. **Fix root cause:** Check disk space, storage mounts, path changes, file ownership/permissions, or accidental key rotation before restarting.
4. **Select a verified pair:** Pick a valid encrypted database (from `CANIS_BACKUP_DIR` or external backups) and its **exact matching `master.key`**. A key that passes format checks is not guaranteed to match the database.
5. **Restore & clean up:** Place the verified `db.dat` and `master.key` in their configured paths with `0600`/`0700` permissions. Remove `db.dat.canis-recovery` from the live directory (CANIS refuses to start while it exists).
6. **Verify before opening traffic:** Start CANIS with client traffic still blocked. Using the official client, decrypt a **known pre-incident test envelope** and verify the plaintext. Only resume normal traffic after decryption succeeds.

## 2. Missing Database & `.canis-recovery`

* **Never run `--init-db` for recovery:** `--init-db` creates a blank database and cannot recover existing keys or decrypt old envelopes.
* **Handling `db.dat.canis-recovery`:** During writes, CANIS moves the previous `db.dat` to `db.dat.canis-recovery` before moving the new file into place. If a crash interrupts a write, `db.dat.canis-recovery` holds the previous committed state. Back it up, verify its matching `master.key`, rename it to `db.dat`, and follow the recovery procedure above.
* **Using automatic snapshots:** If `db.dat` is lost or corrupted, check `CANIS_BACKUP_DIR` (default: `./backups`) for the latest `db-<timestamp>-<seq>.dat` file and restore it using the procedure above.

## 3. Filesystem & Crash Validation

* **Single filesystem:** Keep `db.dat`, temporary files, and `db.dat.canis-recovery` in the same directory on a filesystem that supports atomic same-directory moves.
* **Crash durability:** CANIS calls `force(true)` (fsync) on staged files and backup snapshots before atomic rename, but does not fsync directory metadata. Before using a new filesystem or mount layout in production, test sudden power loss (e.g., VM hard reset) to confirm that either `db.dat` or `db.dat.canis-recovery` survives intact and decrypts a test envelope.
* **Append-only backups (optional):** For extra protection against accidental deletion, set `CANIS_BACKUP_RETENTION=0` and apply `chattr +a` (Linux) on `CANIS_BACKUP_DIR` so CANIS can write new snapshots without being able to delete or overwrite existing ones.
>>>>>>> Stashed changes
