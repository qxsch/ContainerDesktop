# Image updates, signatures and rollback

Open **Images → Updates** (or press `g` then `u`, or choose **Check images for updates** in the command palette). The tab compares every local tag with its registry, verifies Cosign signatures and keeps the image each pull replaced for a week, so a bad update can be undone.

## Check for updates

**Check for updates** asks each image's registry which manifest digest its tag points at now and compares it with the digest the local image was pulled as (its `RepoDigests`). Nothing is pulled. The request is a `HEAD` of the manifest, which Docker Hub does not count against its pull limit; a registry that does not return `Docker-Content-Digest` is asked with a `GET`. Registries are asked four at a time, with a 45-second limit, and with the same credentials the Registries tab uses (**Use Docker**, a session login or anonymous). Like registry browsing, the check and the signature verification run from the desktop, not through the engine, so the engine's [proxy settings](engine-network.md) don't apply to them.

| Status | Meaning |
|---|---|
| **Update available** | The tag points at a different digest in the registry. |
| **Up to date** | The registry still has the local image under this tag. |
| **Not comparable** | The image was built or loaded here, so it has no registry digest. |
| **Check failed** | The registry could not be asked. Hover the badge for its answer. |

Each row also shows the packages of the last SBOM and the combined Trivy and Grype findings of the local image, the same as the Local tab, and how many findings have a fixed version. Those numbers describe the image you have; the registry's newer image is not scanned until you pull it.

The result of the last check is kept until the app quits. Meanwhile, in **Images → Local**, an image whose tag has a newer image in its registry shows an **update** badge that opens this tab. An image kept for a rollback shows a **rollback** badge.

**Update** pulls the tag in the usual pull dialog. **Update all** pulls every tag with an update in the background job dock. A pull points the tag at the new image. Containers keep running on the image they were created from until they are created again, for example with `docker compose up -d` or the container's **Edit** action.

The result stays until the app exits, one list per engine. It is not checked in the background; select **Check for updates** again for a fresh answer.

## Signatures

The **Signature** column verifies Cosign signatures of the image an update would bring (the registry's digest) or, for a tag that is up to date, of the local image. Updates are verified right after a check; choose **Verify** for any other row.

| Result | Meaning |
|---|---|
| **Verified** | A valid signature from a [trusted signer](#trusted-signers) whose scope covers the repository. |
| **Signed** | A valid signature, but the signer is not trusted yet. Keyless signatures show their certificate identity; choose **Trust…** to add it. |
| **Unsigned** | No Cosign signature for this digest. |
| **Invalid** | Signatures exist, but none is valid for this digest. |
| **Not verifiable** | The image is signed only with Sigstore bundles attached as OCI referrers, which this version recognises but does not verify. |
| **Check failed** | The registry could not be asked. |

What is checked:

- The signature tag `sha256-<digest>.sig` (the layout `cosign sign` uses by default) and, in each signature layer, that the signed payload names this exact digest.
- **Key signatures** against the PEM public keys of the trusted signers: ECDSA P-256 and P-384, RSA (PKCS#1 v1.5 and PSS with SHA-256) and Ed25519.
- **Keyless signatures**: the certificate chains to a Fulcio CA of the Sigstore public-good instance, allows code signing, and the signature verifies with it. The Rekor signed entry timestamp is checked against Rekor's public key, the logged entry must hold this signature and certificate, and the time it was logged must fall within the certificate's lifetime. The identity comes from the certificate's subject alternative name, the issuer from the Fulcio issuer extension.

Limits:

- The Fulcio and Rekor roots are built into this version (from `sigstore/root-signing`). When Sigstore rotates them, signatures made with the new keys show as **Invalid** until the app is updated. They are not fetched with TUF at run time.
- Certificate transparency proofs (SCTs) are not checked, and neither are private Sigstore instances.
- Sigstore bundles attached as OCI referrers, the newer format that recent cosign releases can write, are not verified.
- A signature tells you who signed the image, not that the image is safe. Attestations such as SLSA provenance are not evaluated.

The **Find artifacts** action of **Images → Registries** still lists signatures and attestations without verifying them.

### Trusted signers

The **Trusted signers** card at the bottom of the tab lists whose signatures count as **Verified**:

- **Keyless identity**: the certificate identity (an e-mail address or a URI; a trailing `*` matches a prefix, such as `https://github.com/acme/app/.github/workflows/*`) and the OIDC issuer, such as `https://token.actions.githubusercontent.com` for GitHub Actions or `https://accounts.google.com`.
- **Public key**: the contents of `cosign.pub`.
- **Repositories**: a repository or namespace with its registry, such as `ghcr.io/acme/` or `docker.io/library/`. A scope matches that name and its descendants, not similarly named repositories such as `ghcr.io/acme-other`. Empty covers every repository.

The list is saved in `trusted-signers.json` in the app's data folder. Verification results belong to a repository and digest, not just the digest. Saving the list invalidates earlier results and verifies the images checked so far again.

## Roll back

Every pull that gives a tag a different image (from the Updates tab, the pull dialog, **Pull again** or the Registries tab) records a rollback point: the tag, the image it had before and the image it has now. The older image is kept for 7 days: the app's dangling and unused image prunes leave both images of a rollback point alone, like pinned ones. A prune outside the app, or deleting the image, removes it anyway, and the point disappears with it.

The **Roll back** card lists the points of the selected engine with:

- the older and newer image IDs and the days left,
- which packages changed, from the SBOMs of both images (generate them with Syft in each image's **Security** tab),
- the vulnerability counts of both images, from their last scans, older → newer,
- **Compare**, which opens the image comparison of the two images,
- **Roll back**, which points the tag at the older image again. Containers keep the image they were created from; create them again to run the older one. **Use newer image** undoes the rollback.

A tag that was rolled back shows **Update available** again after the next check. Rollback points are saved per engine in `image-rollbacks.json` in the app's data folder. The pull reports a warning if it cannot record a rollback point. If the tag was removed or now refers to another image, rollback stops rather than overwriting the change.
