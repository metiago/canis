# CANIS Operational Recovery Runbook

CANIS does not support automatic failover or distributed recovery. If startup fails or data is corrupted, follow this manual recovery process. See the [master key guide](master-key.md) for key format/permission rules and the [threat model](threat-model.md) for host security assumptions.

## 1. Database recovery steps

1. **Isolate and log:** Stop CANIS and block incoming application traffic. Note the working directory, `CANIS_SECRET_KEY` path, exact error message, and failure timestamp.
2. **Preserve current state:** Before modifying anything, copy `db.dat`, `master.key`, any `db.dat.canis-recovery` file, and relevant logs to secure, restricted storage. Keep the database and key in separate locations.
3. **Fix the root cause:** Check disk availability, path changes, recent deployments, interrupted writes, file permissions, and accidental key changes before restarting.
4. **Select a matching backup pair:** Locate a verified `db.dat` and the exact `master.key` used to encrypt it. A key file with valid permissions and formatting may still be the wrong key for that database.
5. **Restore files:** Place the verified `db.dat` and `master.key` into their configured paths with strict permissions. Move any `db.dat.canis-recovery` file out of the live directory (after backing it up)—CANIS refuses to start while it exists. Never run `--init-db` to bypass a missing database.
6. **Verify before reopening traffic:** Start CANIS with external traffic still blocked. Using the official client, decrypt an **existing test envelope** created before the incident and confirm the plaintext matches its expected value. Only re-enable application traffic after decryption succeeds.

## 2. Missing `db.dat` & `.canis-recovery` files

* **Never use `--init-db` for recovery:** `--init-db` creates an empty database and cannot recover existing keys or decrypt old envelopes.
* **Handling `db.dat.canis-recovery`:** During writes, CANIS moves the previous `db.dat` to `db.dat.canis-recovery` before moving the staged file into place. If a crash interrupts a write, `db.dat.canis-recovery` likely holds the last valid state. Back it up, pair it with its matching `master.key`, and follow the recovery steps above. If no valid pair exists, encrypted envelopes cannot be recovered.

## 3. Filesystem requirements & crash testing

* **Same-filesystem requirement:** Keep `db.dat`, staged temp files, and `db.dat.canis-recovery` in the same directory on a single filesystem that supports atomic same-directory renames. CANIS syncs staged file contents (`fsync`), but does not sync directory metadata across the two rename steps.
* **Validating new storage layouts:** Before deploying to a new filesystem or mount setup, test sudden power-loss behavior (e.g., VM hard-off) on a disposable instance with identical storage settings:
  1. Snapshot the disk before inspecting files after the simulated crash.
  2. Verify that startup and `--init-db` block if a `.canis-recovery` file is left behind.
  3. Restore the database/key pair and confirm both pre-existing envelopes decrypt and recently committed keys survive.
  4. Document the OS, filesystem, mount options, and storage layout. Keep off-host backups of `db.dat` and `master.key` even on validated layouts.
