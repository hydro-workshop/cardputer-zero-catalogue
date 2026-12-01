# Catalogue and Store contract v1

The feed identifier is `hydro-workshop/cardputer-zero-catalogue`. The device
fetches `v1/index.json` beneath its configured official HTTPS Pages origin.
Catalogue schema, Shell protocol, app version and catalogue revision are
independent. In v1 the list carries one current release per app ID.

## Review input and app records

Use one UTF-8 JSON object in `apps/<id>.json`. The source has the same field
names and values as the index record.

| Field | Requirement |
| --- | --- |
| `id` | Stable Shell manifest ID. The v1 allowlist maps `files` to `hydro-workshop/cardputer-zero-files`, `store` to `hydro-workshop/cardputer-zero-store`, and `terminal` to `hydro-workshop/cardputer-zero-terminal`. |
| `name` | 1–32 printable ASCII characters, with no surrounding spaces. |
| `description` | 1–160 printable ASCII characters, with no surrounding spaces. |
| `version` | Shell `MAJOR.MINOR-alpha`. Each component has 1–9 decimal digits and no leading zeros unless it is `0`. Compare the integer pairs lexicographically. `1.0-alpha` is valid, and `1.10-alpha` follows `1.9-alpha`. |
| `shell_protocol` | JSON integer `1`, matching the Shell app interface and app manifest protocol. Compare against the actual host compatibility before enabling installation. |
| `target` | `aarch64-linux-gnu`, the Shell manifest target for Fedora AArch64. |
| `package_format` | `cz-app-tar-gz-v1`. |
| `url` | Exact case-sensitive URL `https://github.com/hydro-workshop/<repo>/releases/download/v<version>/<repo>-<version>-aarch64-linux-gnu.tar.gz`. The initial version uses tag `v1.0-alpha`. |
| `size` | Integer byte length of the complete compressed release asset, 1 through 9,437,184. |
| `sha256` | Lowercase 64-hex SHA-256 of every compressed asset byte. |

Reject unknown fields, duplicate keys, noninteger numeric values for integer
fields and unrecognized schema, hosts or formats. The GitHub release URL has no
query, fragment, port, credentials or percent encoding. Follow redirects only
over HTTPS to exact hostnames `release-assets.githubusercontent.com` or
`objects.githubusercontent.com`. GitHub may add a signed query on these
redirects. Treat unexpected redirects as download failures. Fetch as an
unprivileged user over validated TLS, bound reads to the declared size plus one
and require a complete response with exact length and hash before unpacking.

## Signed index

The envelope is a UTF-8 JSON object with exactly three string fields
`key_id`, `payload` and `signature`. Bound its HTTP body to 98,304 bytes.
The key ID is the lowercase SHA-256 of the pinned raw 32-byte Ed25519 public
key. It serves as a check against that independently provisioned key.
`payload` and `signature` are padded RFC 4648 standard base64 without whitespace.
The decoded payload is at most 65,536 bytes and the signature is exactly
64 bytes. Verify Ed25519 over the ASCII bytes
`cardputer-zero-catalogue-v1\n` (one terminating LF), followed immediately by
the decoded payload bytes. Parse the payload after signature verification.

The payload is a JSON object with exactly these fields.

| Field | Requirement |
| --- | --- |
| `schema` | JSON integer `1`. |
| `feed` | `hydro-workshop/cardputer-zero-catalogue`. |
| `revision` | Positive integer up to 9,007,199,254,740,991. Each new signed payload gets a higher revision. |
| `issued_at`, `expires_at` | UTC `YYYY-MM-DDTHH:MM:SSZ`, with a strictly positive lifetime up to seven days. Fresh means `issued_at <= trusted_now < expires_at`. |
| `apps` | App record array sorted ascending by ID and without duplicates. Empty is valid. |

The generator uses compact ASCII JSON, lexically sorted object keys and one
final LF. Clients verify the exact decoded bytes and need no JSON
canonicalization. The catalogue pin is separate from the Shell updater and
app manifest trust. Obtain the catalogue key through the trusted Store
distribution path. A new pin requires a trusted Store update or equivalent
out-of-band provisioning and preserves the revision floor. Keep private
signing material outside Git and Pages.

## Store cache and replay behavior

- Bootstrap with a pinned key, official endpoint and, when distributed by
  the trusted Store release, a minimum known revision. With a trustworthy UTC
  clock, verify the signature, schema, content, and freshness before
  accepting a fetched index. An initial device without a newer trusted floor
  may accept a still-fresh old revision. A server can withhold new revisions
  until an old revision expires.
- Persist the signed envelope, highest accepted revision and SHA-256 of its
  decoded payload together. Store them in an owner-controlled file. Use a
  lock or transaction around compare-and-commit, then atomic replacement and
  durable file and directory sync. Reject lower revisions and different
  payload hashes at the same revision. An identical revision and hash can
  be used again until expiry. If the cache is lost, rely on the provisioned
  floor. Treat corrupt state as a recovery condition.
- On fetch or clock failure, the matching last verified envelope can be
  reverified against the persisted revision/digest and shown for offline
  browsing, with a stale status when expired or when time is unavailable.
  Browsing must never advance the floor. Require trustworthy UTC and a fresh
  accepted listing before download or install, including when using a
  previously downloaded package. Recheck freshness before promoting and fail
  closed if clock trust is lost. A cached fresh listing has the same bounded
  revocation window as a fetched fresh listing.
- Check the running Shell protocol, target and app ID before offering an
  install. Compare installed and offered versions numerically. Let the Shell
  helper enforce its own update and explicit rollback rules. A catalogue
  revision orders listings and gives no authority to downgrade an app.

## Release package and handoff to Shell

A package is gzip-compressed POSIX ustar, with at most 9,437,184 decompressed
bytes. Use plain flat regular files with names listed below, zero padding and a
standard zero end-of-archive trailer. Reject directories, path prefixes, links,
duplicate names, extended headers, unexpected files and trailing nonzero
bytes. Keep all data unprivileged and stage validated regular files in a
private inbox. Never extract arbitrary archive paths with elevated permissions.

- `cardputer-zero-<id>` is a little-endian ELF64 AArch64 executable of no more
  than 8 MiB. Its last line is the Shell executable marker
  `CZAPP-METADATA=<id> 1 <version>`, preceded and followed by LF. The actual
  app handshake is still part of the Shell protocol.
- `cardputer-zero-<id>.manifest` is the Shell's canonical app manifest
  of no more than 256 bytes. Its exact LF-terminated lines are
  `cardputer-zero-app-v1`, `id=<id>`, `protocol=1`, `version=<version>`,
  `target=aarch64-linux-gnu` and `sha256=<executable SHA-256>`.
- `cardputer-zero-<id>.manifest.sig` is the 64-byte raw Ed25519 signature
  over those manifest bytes with the trusted Shell app release key.
- Terminal also includes `libvterm-LICENSE`, a nonempty regular file up to
  64 KiB. Keep it available to the user with the Terminal distribution.

Publishers can package the Shell-generated members with
`tar --format=ustar -C "$inbox" -cf - <explicit-member-list> | gzip -n > "$asset"`.
Use Bash `set -o pipefail` when running that pipeline. Match the catalogue record
to both the canonical manifest and ELF trailer. The publisher checks them
before signing. Store must check the downloaded bytes and manifest identity
again and defer authorization to the Shell helper.

The Shell helper exposes `cardputer-zero-ui-app verify <id> <bundle-directory>`
as a normal user. From tty2, run `cardputer-zero-store --install <id>` as the
same user who staged the verified download. Store rechecks the cached listing
and archive, then calls the fixed sudo helper with an expiry window and the
ordinary administrator confirmation. The helper consumes the three signed
app files and owns promotion, rollback, privilege and installed-file handling.
It supports Files, Terminal and Store. The tarball is the download transport.
See the [Shell app packaging guide](https://github.com/hydro-workshop/cardputer-zero-shell/blob/main/docs/apps.md)
for full stock installation.
