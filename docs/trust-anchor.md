# Trust anchor publication

v0.1 deliberately does not embed identity in the manifest. Verifying that "this manifest was signed by Blake Corman, not Mallory" requires Blake to publish his fingerprint somewhere the verifier can fetch it from. This document covers how to publish, what to publish, and what each channel does and does not protect.

## What a fingerprint is

The canonical signrun fingerprint format is:

```
sha256:<64 lowercase hex characters>
```

This is the SHA256 of the DER-encoded SubjectPublicKeyInfo (SPKI) of the Ed25519 public key. `signrun init` prints it and writes it to `~/.signrun/PUBKEY_FINGERPRINT.txt`. Example:

```
sha256:a3f7c8b2d1e9f6045b7c8a2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f
```

71 characters total: 7 (`sha256:`) + 64 (hex). Short enough to paste into a README, fit in a tweet, encode in a QR code, or memorize the first 12 chars for at-a-glance recognition.

## What to publish

Publish the full canonical fingerprint string. The verifier passes it to `signrun verify --fingerprint <hex>`. If you also want to support `--pubkey <pubkey-file>` for verifiers who prefer to download the key bytes, publish the PEM-encoded public key file at `~/.signrun/keys/default.ed25519.pub` (mode 0644). Both achieve the same result; the fingerprint is smaller.

Format example for a README:

```markdown
## signrun fingerprint

Verify manifests I sign with:

    signrun verify --fingerprint sha256:a3f7c8b2d1e9f6045b7c8a2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f <manifest.json>

Previous keys (still valid for verifying historical manifests):
- sha256:<old-fingerprint-1> (rotated 2026-XX-XX)
```

## Where to publish

Strongest to weakest, in terms of what an attacker has to compromise to substitute their own fingerprint for yours:

### Immutable channels (preferred)

- **Tagged release commit on the project repo.** A signed tag pointing at a commit that contains your fingerprint in `README.md`, `TRUST_ANCHOR.md`, or similar. Attackers cannot rewrite the tag's history without producing a different commit hash; collaborators who pin to that hash see your fingerprint regardless of what happens to the repo's mutable surfaces.
- **Pinned commit in the project README.** "Verify against the fingerprint at commit `<hash>` in this repo." Same property: the commit hash is immutable.
- **DNS TXT record on a domain you own.** Reasonably immutable if your registrar account is well-protected and you have DNSSEC enabled.

### Mutable but high-trust channels

- **GitHub profile README** (`https://github.com/<you>`). The profile README is editable but tied to your GitHub account. Compromise requires either account takeover or GitHub itself being compromised.
- **Personal website / blog homepage.** Same property: account-or-host compromise.
- **Pinned tweet / Mastodon post.** Slightly weaker: social-account compromise is more common than git-account compromise.

### Channels NOT suitable as trust anchors

- **The manifest itself.** The pubkey embedded in `predicate.verification_material.public_key.key_bytes_base64` proves only envelope self-consistency. An attacker can generate any keypair and embed it.
- **A separate file shipped alongside the manifest** without an independent integrity anchor. If both the manifest and the pubkey file come from the same channel, an attacker who controlled the channel can substitute both.
- **Verbal communication.** Doesn't scale; no audit trail.

## Key rotation and historical fingerprints

After rotating to a new key (`signrun init --force` generates a new keypair), your publication should list both:

```markdown
## signrun fingerprints

Current (use for new manifests):
- sha256:<new-fingerprint> (effective 2026-XX-XX)

Previous (still valid for manifests signed before rotation):
- sha256:<old-fingerprint> (2025-YY-YY through 2026-XX-XX)
- sha256:<older-fingerprint> (2025-ZZ-ZZ through 2025-YY-YY)
```

Verifiers checking a manifest from before the rotation pass the older fingerprint via `--fingerprint`. signrun has no chronological awareness; the verifier picks the fingerprint that matches the manifest's embedded pubkey.

When NOT to remove an old fingerprint:

- If any published artifact (paper, dataset, figure) references a manifest signed with that key, the fingerprint must remain discoverable for verifiers to check the cited record.

**What retaining old fingerprints does NOT protect against.** v0.1 has no trusted timestamps and no revocation mechanism. signrun is chronologically unaware: a verifier with a retained old fingerprint will accept ANY manifest signed by that key, regardless of when it was actually signed. If an attacker steals an old private key, they can produce new manifests signed by it and present them as historical. Those manifests will verify cleanly against the retained fingerprint. v0.1 mitigations are out-of-protocol:

- Pin published artifacts to immutable references (Git commit hash, IPFS CID, signed tag) BEFORE the compromise. A verifier comparing the immutable reference rules out post-compromise forgeries.
- Note the compromise window on your publication channel ("the key with fingerprint sha256:<old> was compromised between 2026-XX-XX and 2026-YY-YY; manifests presented as having been signed during that window cannot be authenticated without an independent immutable reference"). Verifiers reading the notice can apply the correct trust bound.
- Migrate critical references to v0.3's planned Sigstore-keyless attestation when available; OIDC + transparency log + short-lived certificates close this gap in-protocol.

## Channel compromise

If your trust-anchor publication channel is compromised:

1. **The attacker can substitute their fingerprint for yours.** Verifiers fetching the fingerprint from the compromised channel will trust the attacker's manifests.
2. **Previously-fetched fingerprints remain valid.** A verifier who fetched and cached your real fingerprint before the compromise can still check old manifests.
3. **Recovery.** Once you regain control of the channel, post a notice naming the compromise window and re-publish your real fingerprint. Verifiers who acted during the window may have trusted forged manifests; there is no signrun-side mechanism to retract those.

Mitigation: pin to immutable channels (tagged commits, signed releases) for high-stakes manifests. Publish a Git-signed tag with the fingerprint inside; verifiers can independently check the tag's signature against the public Git platform's record of your account.

## What this DOES NOT establish

A `signrun verify --fingerprint <hex>` exit 0 proves: "the signature on this manifest matches the published key at the fingerprint the verifier supplied." It does NOT prove:

- **Real-world identity.** The fingerprint and the channel together associate the manifest with whoever controls the channel. If the channel is your GitHub profile, the manifest is associated with whoever controls your GitHub account at fetch time. Identity is one layer of channel integrity removed.
- **Continuity across key rotations** unless old fingerprints are explicitly retained.
- **Non-repudiation** in a legal sense. v0.1 makes no claims about cryptographic non-repudiation; talk to a lawyer before relying on signrun for legal evidence.

This is "good enough" identity binding for typical scientific reproducibility: a reader of a paper can fetch your published fingerprint and verify the figures' manifests against it, the same way they'd check a `git log --show-signature`. v0.3's planned Sigstore-keyless attestation will move this from "trust the publication channel" to "trust OIDC + a transparency log" for stronger guarantees.
