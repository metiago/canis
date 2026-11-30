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

Before accepting a new filesystem or deployment layout, run the
[database crash durability drill](../server/src/test/java/io/canis/store/CRASH-DURABILITY.md)
on a disposable VM with the same mount and storage configuration. Test interruption after the
old database moves to recovery, after the new database is installed, and after a successful
write returns. Preserve a disk image before inspecting candidates. For each stage, record the
OS, filesystem, mount or volume options, storage configuration, surviving paths, whether the
original encrypted envelope still decrypts, and whether the acknowledged new key survives.
Normal startup and `--init-db` must refuse an unresolved recovery file. Restore a verified
database with its matching master key using the procedure above before returning to service.

Treat a layout as unvalidated until all three sudden-loss stages pass on that layout. Keep
protected backups of both the database and matching key even after validation. A VM hard-off
models sudden guest loss; deployments requiring physical host or storage power-loss guarantees
must validate those separately.

### Validation record

The [2026-11-30 Linux and Windows CI run](https://github.com/metiago/canis-kms/actions/runs/46513539411)
passed the POSIX symlink and unwritable-directory failure cases, including sanitized failure
logs. Those one-time POSIX cases were removed after validation. CI now rehearses process crashes
at each replacement stage on both runners.

On 2026-11-30, the crash drill's process-halt mode ran on a local Windows NTFS volume. The
`old-moved` check found a valid recovery file and no active database; the `new-installed` check
found both candidates valid and startup refused the unresolved recovery file; the `returned`
check found the acknowledged new key in the active database with no recovery file. Each check
also verified that the original encrypted envelope remained decryptable. This is process-crash
evidence only. Sudden VM or storage power-loss behavior and deployment-specific mount layouts
have not yet been validated.

## Master-key problems

| Symptom | Operator action |
| --- | --- |
| Missing key file or `missing_file` | Check the configured path, mount, and protected backups. Restore the original key matched to the database; do not generate a replacement. |
| Incorrect key file | A file may pass loader checks but fail database authentication. Find the key paired with the selected database and restore that verified pair. |
| Replaced key file | Stop the service, preserve both versions if available, determine when replacement occurred, and restore the key paired with the database. Restart to load the corrected file. |
| Permission or ownership failure, including `unsafe_permissions` or `unreadable_file` | Check the service identity, file and immediate-parent ownership, POSIX mode or Windows ACL, and path accessibility. Correct the deployment configuration under trusted administrative control; do not weaken access restrictions. |

After any master-key correction, perform the same existing-envelope decryption check before
returning to service. A missing, wrong, or irretrievable key cannot be reconstructed from the
encrypted database.
