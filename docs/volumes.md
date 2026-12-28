# Volume safety: clones, save points, backups and restores

Container Desktop can copy, protect and recover Docker volumes of the selected engine. Everything is a real Docker operation against that engine: data is moved by short-lived helper containers (a `busybox` image the app already uses for the Files tab) and, for backups, by the Docker Engine API. Open a volume (Volumes page, Browse files) to get its drawer: **Files**, **Save points**, **Backups** and **Schedule**. The existing Files actions are unchanged.

## Live copy or consistent copy

Every copy (clone, save point, export, backup, scheduled run) is one of these, and the label is shown wherever the copy is listed:

| Label | What happened | Application-consistent? |
| --- | --- | --- |
| **Live copy** | Containers that write to the volume kept running. Files can be half written (a database mid-transaction). | No |
| **Idle** | No container with a read-write mount was running. Nothing could change the files. | Yes |
| **Paused** | Writers were frozen (`docker pause`) while the copy was taken, then resumed. | Only when a flush command ran first |
| **Stopped** | Writers were stopped and started again afterwards. | Yes |

The choice is made per copy: *Keep running (live copy)*, *Pause containers that write to the volume*, *Stop containers that write to the volume and start them again*. Containers that mount the volume read-only are never touched.

Pausing alone freezes processes but does not make a database write its buffers to disk, so a paused copy is marked application-consistent only when it also ran a **flush command**. The advanced "Application-consistent workflow" section takes a command per container: it runs before the freeze (for example `psql -c CHECKPOINT` or `redis-cli SAVE`) and an optional one after the resume. The sequence is flush, freeze, copy, resume. If a *before* command fails, the whole operation is cancelled and nothing was changed. Hooks run inside the container with `docker exec` and have 120 seconds. Stopped containers are started again even when the copy fails or is cancelled, and a journal in the app data folder puts frozen or stopped containers back if the app was killed in between (at the next start).

## Clone

Copies a volume into a **new** volume (the target name must not exist; nothing is ever overwritten). Row action *Clone* on the Volumes page. Owner, permissions, timestamps, symlinks and hard links are kept (BusyBox `tar`; extended attributes and ACLs are not copied by clones and save points).

## Save points

A save point is a copy of a volume kept next to it in the same engine, so it is fast and needs no extra tools. Technically it is a volume named `cdsp-<id>` whose labels (`dev.containerdesktop.savepoint*`) record the source volume, the time, the note, how it was taken and which containers were paused or stopped. They:

* are hidden from the volume list and from bulk selection (the Volumes header shows "N save points"), are excluded from reclaimable space and **cannot be deleted through the normal volume delete** (use the Save points tab);
* are excluded from *Prune unused* (the app adds a `label!` filter). A manual `docker volume prune --all` on the command line does not know about this and would remove them;
* survive the deletion of their source volume. The **Save points** button on the Volumes page lists those, so a deleted volume can be recovered as a new volume.

Kinds: manual, scheduled, before edit, before delete, before restore, before import.

### Automatic save points

* Every **restore and import into an existing volume** first takes a save point of the current state (always, not optional). If that fails, the restore does not start and nothing is changed.
* **Before changes** (Schedule tab, opt-in per volume): a save point before the first edit in the Files tab (one per ten minutes; if it fails the edit is blocked) and before the volume is deleted. A volume that a container still uses cannot be deleted anyway, so a before-delete save point is only taken when no container uses it. Save points can also not be deleted while a job uses them.
* The number of automatic save points kept is `keep` (default 5), applied after each new one.

## Restore

`Restore` takes a save point, a backup (local file or registry) or an imported file as the source, and one of three modes:

| Mode | Behaviour |
| --- | --- |
| **New** (default) | The target must not exist. A new volume is created and filled. If it fails, the new volume is removed again. |
| **Replace** | The target's content is replaced by the source's (files that are not in the source are removed). |
| **Merge** | The source's files are written over the target; other files stay. |

Replace and Merge ask for an explicit confirmation that names the target. Safety rules:

1. The source is **verified first**: archive checksum and decryption are checked, the tar is validated end to end, and nothing is written yet.
2. Running writers must be stopped. The app refuses while containers write to the target unless you tick *Stop these containers for the restore and start them again*.
3. A **save point of the current state is taken first**. If the restore fails, the volume is **rolled back** automatically from it, and the error says so (or names the save point when even the rollback failed). That save point is kept afterwards (it is the "restore previous state" button: restore it to go back).
4. From the moment the data is replaced the job can no longer be cancelled, because stopping halfway would leave a half-replaced volume.

## Export and import

*Export* writes a `.tar`, `.tar.gz` or `.age` file into a folder you pick (Downloads when empty). The file name is `volume-<name>-<UTC time>`; an existing file is **never overwritten**. Exports are not tracked: retention never touches them. A file created from a live volume is labelled as live in the job log.

*Import* (Volumes header) reads a tar, gzip or age file (detected by content, not by name) into a new volume or, with the overwrite confirmation and a save point, into an existing one. Archives from `tar` and from this app both work. Encrypted files ask for the passphrase or the age secret key.

### Host path protection

An archive is untrusted input. Every entry is checked before and while it is written, and the bytes that were checked are the bytes that are uploaded:

* rejected: absolute paths, `..`, NUL bytes, entries below a symlink that the archive created, hard links that point outside the archive or through symlinks, device nodes, sparse files, unknown entry types, PAX path overrides that disagree with the real name;
* limits: 1 TiB and 50 million entries per archive;
* set-uid files only produce a warning;
* the engine runs the extraction in a helper container with only the target volume mounted, never a host path.

A rejected or failing archive leaves the target as it was (new volumes are removed, existing ones are restored from the pre-change save point).

## Backups

A backup is an archive of a volume stored outside the engine: a file in the app's **backup folder** (`<app data>/volumes/<engine>/backups`, shown by *Open backup folder*), and/or an image in an OCI registry. A small manifest records the volume, when, the size (stored and raw), compression, encryption, the SHA-256 of the archive, the capture (live, idle, paused, stopped and the containers), whether it is local, and the registry reference.

* **Compression**: gzip (default) or none.
* **Encryption**: [age](https://age-encryption.org) (the `age` Rust crate, the reference format; files can be opened with the age command line tool as well). Either a **passphrase** (minimum 8 characters, never stored, you need it to restore) or an **age public key** (recipient). *Generate key* creates a key pair: the public key goes into the form, the secret key is shown once and is never stored by the app. Store it somewhere safe; without it or the passphrase an encrypted backup cannot be read, by anyone.
* **Local folder**: files are written to a `.partial` name first, the manifest is written, and only then the archive gets its final name, so a crash never leaves something that looks complete. Folders are private to the user (`0700`/`0600` on Unix).
* **Registry**: pushes the archive as a single-layer image built from scratch (it holds `backup/manifest.json` and `backup/archive`) to a repository you name (for example `ghcr.io/me/backups`, no tag; a unique tag `<volume>-<time>-<id>` is generated, so nothing in the registry is ever overwritten). The docker CLI of the selected engine pushes it, using the credentials stored by `docker login`. Container Desktop never reads or stores them; if the registry says denied, the error tells you to `docker login <host>`. Restoring from the registry pulls the image, verifies the checksum and removes the image again if it was not there before. Needs the `docker` CLI in the PATH.
* **Verify before trust**: a restore checks the SHA-256 and the tar structure before it writes anything.
* **Delete** removes the local archive and the record. The registry copy stays; remove it with your registry's tools.

## Schedules and retention

The Schedule tab has two plans per volume, **Save points** and **Backups**, each with an interval (hourly to every 90 days; presets hourly, 6 h, 12 h, daily, weekly), a capture mode (live, pause or stop, with optional flush commands) and **retention**:

* keep the newest `keep_last` (at least 1), and of the older ones remove everything (when `max_age_days` is 0) or only those at least `max_age_days` old;
* **only items created by this schedule are ever removed**: scheduled save points of that volume and backups whose origin is *schedule*. Manual save points, manual backups, exports and registry copies are never deleted, and an item that a job or container is using is skipped;
* scheduled backups cannot ask for a passphrase, so they encrypt to an **age public key** (or are not encrypted).

A new plan first runs about five minutes after you enable it, then every interval. After a failure it retries after one hour, doubling with each further failure (2, 4, 8 hours) but never later than the interval; the failure and its message stay visible on the plan, and a failed plan does not stop other plans. A volume that no longer exists records a failure. **Run now** runs a plan immediately.

**Schedules only run while Container Desktop is running.** Runs that were missed while it was closed happen shortly after the next start (about 30 seconds after launch, then every minute).

## Jobs

Operations run in the backend, not in the page, so they go on when you open another page or close the drawer. The UI keeps the list in its store: running jobs show the phase, bytes and a progress bar where the total is known; a failed job stays listed in red with its message and log until you dismiss it; warnings (a live copy, a container that could not be resumed) are amber. At most two data-moving jobs run at a time, and one volume has at most one running job. Quitting the app cancels running jobs and starts paused or stopped containers again; a step that can no longer be cancelled (the data replacement of a restore) is given 20 seconds, after which the pre-change save point is the way back.

## Limits

* Schedules need the app to be running.
* Retention applies only to what the app created itself and never to the registry.
* Clones, save points and restores that use a save point copy with BusyBox `tar`, which does not carry extended attributes or ACLs; archives made by the Docker Engine API keep them.
* Compression is gzip only; sparse files are written out in full and sparse archives are refused on import.
* A live copy is only as consistent as the files were while it ran.
* The registry destination needs the `docker` CLI and a prior `docker login` for private registries.
* `docker volume prune --all` on the command line can remove save points.

## For developers

The code is in `crates/engine/src/volumes/` (`savepoint`, `restore`, `backup`, `archive`, `quiesce`, `schedule`, `registry`, `policy`, ...), the shared wire types in `crates/models/src/volumes.rs`, the commands in `src-tauri/src/volumes.rs` and the drawer in `ui/src/pages/volume_drawer*.rs`. Unit tests run with `cargo test -p cd-engine --lib volumes`. The real-engine suite is opt-in and only touches resources named `cdvt-<random>-...`:

```powershell
$env:CD_VOLUME_E2E_ENDPOINT = 'npipe:////./pipe/docker_engine'   # unix:///var/run/docker.sock elsewhere
cargo test -p cd-engine --test volumes_e2e -- --test-threads=1 --nocapture
```

Set `CD_VOLUME_E2E_REGISTRY` to a repository (for example `localhost:5000/cdvt` served by a local `registry:2`) to include the registry round trip.
