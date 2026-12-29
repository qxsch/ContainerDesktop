# Volume safety: clones, save points, backups and restores

Open a volume in **Volumes** to use its **Files**, **Save points**, **Backups** and **Schedule** tabs. The desktop app moves data on the selected engine through the Docker Engine API and short-lived BusyBox containers. The browser demo simulates these operations.

## Live copy or consistent copy

For a clone, save point, export or backup, choose whether to leave writers running, pause them or stop them. The label describes the capture procedure, not a guarantee about database consistency. Check for other writers outside Docker and follow the application's backup instructions.

| Label | What happened |
| --- | --- |
| **Live copy** | Writers kept running. A file can be copied mid-write. |
| **No active writers** | Docker reported no active containers with a writable mount of this volume. |
| **Paused** | Writers were frozen during capture. Pausing does not flush application buffers. |
| **Paused, flushed** | A before-command succeeded for every writer before the pause. The app cannot check what those commands flushed. |
| **Stopped** | Docker stopped the writers before capture. After a 30-second shutdown deadline Docker can force them to exit. |

Only containers with writable mounts are automatically paused or stopped. A writer that was already paused stays paused. Handle paused, restarting or auto-remove writers manually before choosing **Stop**: stopping an auto-remove container would delete it.

Under **Application-consistent workflow**, enter application-specific commands to run inside each named container before capture and, optionally, after resuming. Each command has a 120-second timeout. A failed before-command cancels the copy and the app attempts the after-commands for earlier completed steps. Cancellation cannot undo commands already run.

The app attempts to resume or restart the containers it changed, even after a failed or cancelled copy. It records pending changes in a journal before asking Docker to pause or stop a writer. If recovery fails, check the job warnings and container states. Unfinished entries are retried on shutdown or when the engine is first used after an app restart. Recovery does not replay application commands.

## Btrfs snapshots

On a new Btrfs data disk, the built-in Windows and macOS engines take a temporary read-only snapshot for clones, save points, exports and backups of ordinary local volumes. With **Pause** or **Stop**, the app resumes writers and runs after-commands immediately after the snapshot, before copying files or writing the archive. The job log shows when a snapshot is taken. **Live copy** still allows in-flight writes at capture time. A snapshot does not flush a database.

The snapshot covers Docker's volumes subvolume, not its images or container layers. Only the selected volume's data is mounted read-only in the helper. Changes to other volumes can temporarily retain disk space until the job removes the snapshot. If the app ends abruptly before a job removes its snapshot, the app removes it after its next start, even if the engine kept running. The guest also removes abandoned snapshots at every engine startup. Clones and save points are ordinary Docker volumes; where supported, reflinks share the unchanged file data until either copy is modified. Backups and exports remain independent archives.

Existing ext4 data disks are not converted. On those disks, external engines, volumes with custom drivers or mount options, and layouts with nested mounts or subvolumes that cannot be captured safely, the app uses the usual Docker copy and keeps writers paused or stopped throughout the transfer. If taking a snapshot fails, the job attempts to resume writers and reports the failure instead of switching to a live copy. Restoring over existing data still requires writers to stay stopped throughout the restore.

## Clone

Copies a volume into a **new** volume (the target name must not exist; nothing is ever overwritten). Row action *Clone* on the Volumes page. Owner, permissions, timestamps, symlinks and hard links are kept (BusyBox `cp` or `tar`; extended attributes and ACLs are not copied by clones and save points).

## Save points

A save point is a copy of a volume kept next to it in the same engine, so it is fast and needs no extra tools. Technically it is a volume named `cdsp-<id>` whose labels (`dev.containerdesktop.savepoint*`) record the source volume, the time, the note, how it was taken and which containers were paused or stopped. They:

* are hidden from ordinary volume and mount pickers, excluded from reclaimable space and protected from normal file edits and deletion. Manage them on the **Save points** tab;
* are excluded from **Prune unused**. The desktop removes unused local volumes individually so it can honor before-delete protection. A manual `docker volume prune --all` outside the app can still delete save points;
* survive the deletion of their source volume. The **Save points** button on the Volumes page lists those, so a deleted volume can be recovered as a new volume.

Kinds: manual, scheduled, before edit, before delete, before restore, before import.

### Automatic save points

* Every **restore and import into an existing volume** first takes a mandatory save point. If that fails, the app does not overwrite the target.
* **Before changes** (Schedule tab, opt-in per volume) takes a save point before the first Files edit in a ten-minute window and before deletion. A failed copy blocks the change. A restore starts a fresh edit window. A container still using the volume blocks deletion. Save points in use by a job cannot be deleted.
* The number of automatic save points kept is `keep` (default 5), applied after each new one.

## Restore

`Restore` takes a save point, a backup (local file or registry) or an imported file as the source, and one of three modes:

| Mode | Behaviour |
| --- | --- |
| **New** (default) | The target must not exist. The app creates and fills a volume and attempts to remove its own unfinished volume on failure. |
| **Replace** | The target's content is replaced by the source's (files that are not in the source are removed). |
| **Merge** | The source's files are written over the target; other files stay. |

Replace and Merge ask for an explicit confirmation that names the target. Safety rules:

1. The app checks the selected save point or validates an archive end to end, including decryption and the recorded checksum when available, before changing the target.
2. Stop writers yourself or choose *Stop these containers for the restore and start them again*. The app checks for writers again around the safety copy and rechecks the target's Docker metadata before overwriting it.
3. The app takes a **save point of the current state**. If applying the restore fails, it attempts to roll back from this point. If rollback also fails, the error identifies the save point to inspect before resuming writes. You can also restore that point later to undo a successful restore, subject to automatic retention.
4. Once replacement starts, the job can no longer be cancelled. Do not start other writers or replace the volume during a restore.

## Export and import

*Export* writes a `.tar`, `.tar.gz` or `.age` file into a folder you pick (Downloads when empty). The file name is `volume-<name>-<UTC time>`; an existing file is **never overwritten**. Exports are not tracked: retention never touches them. A file created from a live volume is labelled as live in the job log.

*Import* (Volumes header) reads a tar, gzip or age file (detected by content, not by name) into a new volume or, with the overwrite confirmation and a save point, into an existing one. Archives from `tar` and from this app both work. Encrypted files ask for the passphrase or the age secret key.

### Host path protection

An archive is untrusted input. Every entry is checked before and while it is written, and the bytes that were checked are the bytes that are uploaded:

* rejected: absolute paths, `..`, NUL bytes, entries below a symlink that the archive created, hard links that point outside the archive or through symlinks, device nodes, sparse files, unknown entry types, PAX path overrides that disagree with the real name;
* limits: 1 TiB and 50 million entries per archive;
* set-uid files only produce a warning;
* the engine runs the extraction in a helper container with only the target volume mounted, never a host path.

An archive rejected during preflight does not change the target. A failure during extraction triggers the cleanup or rollback described above.

## Backups

A backup is an archive stored outside the engine, in the app's **Backup folder** (`<app local data>/volumes/<engine>/backups`), in an OCI registry or both. The manifest records the volume, time, sizes, compression, encryption, SHA-256 checksum, capture details and storage location. Open **Volumes > Backups** for the selected engine's catalog, including backups of deleted volumes. Use **From registry** with an explicit tag or SHA-256 digest to restore without a local record.

* **Compression**: gzip (default) or none.
* **Encryption**: [age](https://age-encryption.org) (the `age` Rust crate, the reference format; files can be opened with the age command line tool as well). Either a **passphrase** (minimum 8 characters, never stored, you need it to restore) or an **age public key** (recipient). *Generate key* creates a key pair: the public key goes into the form, the secret key is shown once and is never stored by the app. Store it somewhere safe; without it or the passphrase an encrypted backup cannot be read, by anyone.
* **Local folder**: the app writes a `.partial` file and its manifest before publishing the archive without overwriting an existing file. On Unix, the backup folder uses `0700` and new files use `0600`.
* **Registry**: enter a repository without a tag, for example `ghcr.io/me/backups`. The engine pushes a single-layer image containing `backup/manifest.json` and `backup/archive`. The generated tag includes the volume, UTC time and a random backup ID to avoid collisions. Use registry-side tag protection if overwrites must be prevented. Encryption protects the archive, not the tag or manifest.
* **Access**: transfers use the selected engine and the [Images > Registries credential mode](registries.md#credentials), not a separate Docker CLI login. Authenticated transfers require a local socket or named pipe. Schedule unattended backups with credentials that will be available after a restart.
* **Restore**: the app refuses a local tag collision and can reuse a local image by immutable digest. It reads the files without running the image and attempts to remove temporary readers and image references. It checks the archive against the manifest and, when restoring a registry copy from the catalog, compares the backup ID and checksum with the local record. A checksum alone does not authenticate the publisher. Only use trusted sources.
* **Delete** removes the local archive and the record. The registry copy stays; remove it with your registry's tools.

## Schedules and retention

The Schedule tab has two plans per volume, **Save points** and **Backups**, each with an interval (hourly to every 90 days; presets hourly, 6 h, 12 h, daily, weekly), a capture mode (live, pause or stop, with optional flush commands) and **retention**:

* keep the newest `keep_last` (at least 1), and of the older ones remove everything (when `max_age_days` is 0) or only those at least `max_age_days` old;
* **only items created by this schedule are ever removed**: scheduled save points of that volume and backups whose origin is *schedule*. Manual save points, manual backups, exports and registry copies are never deleted, and an item that a job or container is using is skipped;
* scheduled backups cannot ask for a passphrase, so they encrypt to an **age public key** (or are not encrypted).

A new plan first runs about five minutes after you enable it, then every interval. After a failure it retries after one hour, doubling with each further failure (2, 4, 8 hours) but never later than the interval; the failure and its message stay visible on the plan, and a failed plan does not stop other plans. A volume that no longer exists records a failure. **Run now** runs a plan immediately.

**Schedules run only while Container Desktop is running and the engine is selected and connected.** Missed runs are picked up when that engine is available again. The scheduler checks about 30 seconds after launch, then once a minute.

## Jobs

Closing the drawer or switching engines does not move or cancel a job. Return to its engine to see progress, failures and warnings. At most two data-moving jobs run at a time, with one job per volume. On exit the app requests cancellation and waits up to 20 seconds for running jobs. Avoid quitting during a restore: an interrupted replacement may need manual recovery from the pre-change save point.

## Limits

* Retention applies only to what the app created itself and never to the registry.
* Clones, save points and restores from save points do not carry extended attributes or ACLs. Test recovery with your workload before relying on a backup.
* Compression is gzip only; sparse files are written out in full and sparse archives are refused on import.
* A live copy is only as consistent as the files were while it ran.
* `docker volume prune --all` on the command line can remove save points.

## For developers

The code is in `crates/engine/src/volumes/` (`savepoint`, `restore`, `backup`, `archive`, `quiesce`, `schedule`, `registry`, `policy`, ...), the shared wire types in `crates/models/src/volumes.rs`, the commands in `src-tauri/src/volumes.rs` and the drawer in `ui/src/pages/volume_drawer*.rs`. Unit tests run with `cargo test -p cd-engine --lib volumes`. The real-engine suite is opt-in and only touches resources named `cdvt-<random>-...`:

```powershell
$env:CD_VOLUME_E2E_ENDPOINT = 'npipe:////./pipe/docker_engine'   # unix:///var/run/docker.sock elsewhere
cargo test -p cd-engine --test volumes_e2e -- --test-threads=1 --nocapture
```

Set `CD_VOLUME_E2E_REGISTRY` to a repository (for example `localhost:5000/cdvt` served by a local `registry:2`) to include the registry round trip.

On Linux with Btrfs support, `btrfs-progs` and loop devices, `sudo sh backend/test-snapshots.sh` exercises the guest helper in a private mount namespace with disposable Btrfs and ext4 filesystems.
