"""Fixture assets, keys, and a local HTTP Pages round trip."""
import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import functools
import gzip
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.request import urlopen

import catalogue as cz
import ed25519

ISSUED = "2026-12-02T00:00:00Z"
EXPIRES = "2026-12-05T00:00:00Z"
NOW = cz.timestamp("2026-12-03T00:00:00Z")
SEED = bytes(range(32))
APP_SEED = bytes(range(32, 64))
PUBLIC = ed25519.keypair(SEED)[0]
APP_PUBLIC = ed25519.keypair(APP_SEED)[0]


def package(app, *, machine=183, version="1.0-alpha", protocol=1):
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 3, machine, 1) + bytes(40)
    binary = header + f"\nCZAPP-METADATA={app} {protocol} {version}\n".encode("ascii")
    manifest = (f"cardputer-zero-app-v1\nid={app}\nprotocol={protocol}\nversion={version}\n"
                f"target={cz.TARGET}\nsha256={cz.digest(binary)}\n").encode("ascii")
    name = f"cardputer-zero-{app}"
    files = {name: binary, name + ".manifest": manifest,
             name + ".manifest.sig": ed25519.sign(manifest, APP_SEED)[1]}
    if app == "terminal":
        files["libvterm-LICENSE"] = b"TEST ONLY license fixture\n"
    return files


def tar_bytes(members, *, extra=None, trailer=b""):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if extra is not None:
            archive.addfile(extra)
    return gzip.compress(out.getvalue() + trailer, mtime=0)


def entry(app, asset):
    repo = "cardputer-zero-" + app
    version = "1.0-alpha"
    return dict(id=app, name=app.title(), description="Test fixture", version=version,
                target=cz.TARGET, shell_protocol=1, package_format=cz.FORMAT,
                url=f"https://github.com/hydro-workshop/{repo}/releases/download/"
                    f"v{version}/{repo}-{version}-{cz.TARGET}.tar.gz",
                size=len(asset), sha256=cz.digest(asset))


@contextmanager
def serve(root):
    class QuietHandler(SimpleHTTPRequestHandler):
        def log_message(self, _format, *_args):
            pass

    handler = functools.partial(QuietHandler, directory=str(root))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            worker.join()


def fetch(url):
    with urlopen(url, timeout=5) as response:
        return response.read()


class CatalogueTest(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(workspace)
        self.apps = self.root / "apps"
        self.apps.mkdir()
        self.site = self.root / "pages"
        self.index = self.site / cz.ENDPOINT
        self.index.parent.mkdir(parents=True)
        (self.site / ".nojekyll").touch()

    def fixtures(self):
        entries = []
        for app in ("terminal", "store", "files"):
            raw = tar_bytes(package(app))
            data = entry(app, raw)
            (self.apps / f"{app}.json").write_bytes(cz.json_bytes(data))
            asset_path = self.site / data["url"].split("/")[-1]
            asset_path.write_bytes(raw)
            entries.append(data)
        return entries

    def payload(self, revision=7):
        return cz.payload_bytes(self.apps, revision, ISSUED, EXPIRES)

    def signed(self, revision=7):
        return cz.envelope(self.payload(revision), SEED)

    def test_empty_listing_and_version_order(self):
        self.assertEqual(cz.load_json(self.payload())["apps"], [])
        self.assertLess(cz.version_key("1.9-alpha"), cz.version_key("1.10-alpha"))
        self.assertLess(cz.version_key("1.99-alpha"), cz.version_key("2.0-alpha"))
        for version in ("01.0-alpha", "v1.0-alpha", "1.0", "1.0-alpha.1", "1.0.0-alpha"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                cz.version_key(version)

    def test_ed25519_rfc8032_vector(self):
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public, signature = ed25519.sign(b"", seed)
        self.assertEqual(public.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.assertEqual(signature.hex(), "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                         "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519.verify(b"", signature, public))

    def test_static_http_generation_signing_and_delivery(self):
        self.fixtures()
        payload = self.payload()
        self.assertEqual(payload, self.payload())
        self.assertEqual(self.signed(), self.signed())
        seed = self.root / "fixture.seed"
        seed.write_bytes(SEED)
        seed.chmod(0o600)
        release = self.root / "fixture.release-public"
        release.write_bytes(APP_PUBLIC)
        pinned = self.root / "fixture.catalogue-public"
        pinned.write_bytes(PUBLIC)
        clock = datetime.now(timezone.utc).replace(microsecond=0)
        fmt = "%Y-%m-%dT%H:%M:%SZ"
        issued = clock.strftime(fmt)
        expires = (clock + timedelta(days=3)).strftime(fmt)
        argv = ["catalogue.py", "sign", "--apps", str(self.apps), "--revision", "7",
                "--after-revision", "6", "--issued", issued, "--expires", expires,
                "--seed", str(seed), "--release-public", str(release), "--output", str(self.index)]

        with serve(self.site) as site:
            def fixture_download(data):
                return fetch(f"{site}/{data['url'].split('/')[-1]}")

            with patch("sys.argv", argv), patch.object(cz, "download_asset", fixture_download):
                with patch("sys.stdout", new_callable=io.StringIO):
                    cz.cli()
            received = self.root / "downloaded-index.json"
            received.write_bytes(fetch(f"{site}/{cz.ENDPOINT}"))
            self.assertEqual(received.read_bytes(), self.index.read_bytes())
            result = subprocess.check_output([
                sys.executable, str(cz.ROOT / "catalogue.py"), "verify", str(received),
                "--public", str(pinned), "--now", issued,
            ])
            listing = cz.load_json(result)["catalogue"]
            self.assertEqual([app["id"] for app in listing["apps"]], ["files", "store", "terminal"])
            for app in listing["apps"]:
                self.assertEqual(cz.asset_files(app, fixture_download(app), APP_PUBLIC),
                                 package(app["id"]))
            original = self.index.read_bytes()
            argv[argv.index("--after-revision") + 1] = "7"
            with patch("sys.argv", argv), self.assertRaisesRegex(ValueError, "Revision must increase"):
                cz.cli()
            argv[argv.index("--revision") + 1] = "8"
            with patch("sys.argv", argv), patch.object(cz, "download_asset", return_value=b"wrong"):
                with self.assertRaisesRegex(ValueError, "asset mismatch"):
                    cz.cli()
            self.assertEqual(self.index.read_bytes(), original)

    def test_tampering_pin_and_malformed_envelopes(self):
        signed = self.signed()
        for field in ("signature", "payload"):
            doc = cz.load_json(signed)
            value = bytearray(base64.b64decode(doc[field]))
            value[0] ^= 1
            doc[field] = cz.base64_value(value)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "signature"):
                cz.verify_envelope(cz.json_bytes(doc), PUBLIC, now=NOW)
        with self.assertRaisesRegex(ValueError, "pin"):
            cz.verify_envelope(signed, APP_PUBLIC, now=NOW)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            cz.verify_envelope(b'{"payload":"x","payload":"y"}', PUBLIC, now=NOW)
        with self.assertRaisesRegex(ValueError, "too large"):
            cz.verify_envelope(b"x" * (cz.MAX_ENVELOPE + 1), PUBLIC, now=NOW)

    def test_freshness_rollback_and_offline_cache(self):
        signed = self.signed()
        _, state = cz.verify_envelope(signed, PUBLIC, now=NOW)
        floor = dict(floor=state["revision"], previous_digest=state["payload_sha256"])
        for now in (cz.timestamp(EXPIRES), cz.timestamp(ISSUED) - timedelta(seconds=1), None):
            with self.subTest(now=now), self.assertRaisesRegex(ValueError, "not current"):
                cz.verify_envelope(signed, PUBLIC, now=now, **floor)
        with self.assertRaisesRegex(ValueError, "rollback"):
            cz.verify_envelope(self.signed(6), PUBLIC, now=NOW, **floor)
        self.fixtures()
        with self.assertRaisesRegex(ValueError, "same revision"):
            cz.verify_envelope(self.signed(), PUBLIC, now=NOW, **floor)
        cz.verify_envelope(self.signed(8), PUBLIC, now=NOW, **floor)
        cached, _ = cz.verify_envelope(signed, PUBLIC, now=None, browse=True, **floor)
        self.assertEqual(cached["revision"], 7)
        with self.assertRaisesRegex(ValueError, "cache"):
            cz.verify_envelope(self.signed(8), PUBLIC, now=None, browse=True, **floor)
        for expiry in (ISSUED, "2026-12-10T00:00:00Z"):
            with self.subTest(expiry=expiry), self.assertRaisesRegex(ValueError, "lifetime"):
                cz.payload_bytes(self.apps, 7, ISSUED, expiry)

    def test_malformed_entries_and_duplicates(self):
        data = self.fixtures()[-1]
        bad = [("id", "unofficial"), ("size", True), ("sha256", "0"), ("shell_protocol", 2),
               ("shell_protocol", True), ("target", "x86_64-linux-gnu"),
               ("name", "bad\nname"), ("description", ""), ("package_format", "rpm"),
               ("url", data["url"].replace("github.com", "github.com.attacker.example")),
               ("url", data["url"].replace("https:", "http:")), ("url", data["url"] + "?x=1"),
               ("url", data["url"].replace("/v1.0-alpha/", "/latest/")),
               ("url", data["url"].replace("aarch64", "x86_64"))]
        for key, value in bad:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                cz.validate_entry(dict(data, **{key: value}))
        (self.apps / "unofficial.json").write_bytes(cz.json_bytes(data))
        with self.assertRaisesRegex(ValueError, "filename"):
            self.payload()
        (self.apps / "unofficial.json").unlink()
        unnamed = self.apps / "files.JSON"
        unnamed.write_bytes(cz.json_bytes(data))
        with self.assertRaisesRegex(ValueError, "source JSON"):
            self.payload()
        unnamed.unlink()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            cz.load_json(b'{"id":"files","id":"terminal"}')
        doc = cz.load_json(self.payload())
        doc["apps"] = [data, data]
        with self.assertRaisesRegex(ValueError, "unique"):
            cz.validate_payload(doc)
        doc["apps"] = self.fixtures()
        with self.assertRaisesRegex(ValueError, "sorted"):
            cz.validate_payload(doc)

    def test_release_redirect_policy(self):
        for host in cz.RELEASE_HOSTS:
            self.assertTrue(cz.release_redirect(f"https://{host}/asset?signature=temporary"))
            for url in (f"http://{host}/asset", f"https://{host}.evil/asset",
                        f"https://{host}:443/asset", f"https://someone@{host}/a", f"https://{host}/a#b"):
                self.assertFalse(cz.release_redirect(url))

    def test_invalid_packages(self):
        files = package("files")
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../payload"
        wrong_manifest = dict(files)
        wrong_manifest["cardputer-zero-files.manifest"] = b"wrong"
        wrong_signature = dict(files)
        wrong_signature["cardputer-zero-files.manifest.sig"] = bytes(64)
        valid = tar_bytes(files)
        with self.assertRaisesRegex(ValueError, "asset mismatch"):
            cz.asset_files(entry("files", valid), valid[:-1], APP_PUBLIC)
        checks = [
            (tar_bytes(package("files", machine=62)), "AArch64"),
            (tar_bytes(dict(files, **{"cardputer-zero-files": package("terminal")["cardputer-zero-terminal"]})),
             "identity"),
            (tar_bytes(package("files", version="1.1-alpha")), "identity"),
            (tar_bytes(package("files", protocol=2)), "identity"),
            (tar_bytes(wrong_manifest), "manifest differs"),
            (tar_bytes(wrong_signature), "signature"),
            (tar_bytes(files, extra=link), "tar member"),
            (tar_bytes(dict(files, **{"../escape": b"bad"})), "tar member"),
            (tar_bytes(files, extra=tarfile.TarInfo("./cardputer-zero-files")), "tar member"),
            (tar_bytes(files, trailer=b"X" + bytes(511)), "tar trailer"),
        ]
        for raw, reason in checks:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                cz.asset_files(entry("files", raw), raw, APP_PUBLIC)


if __name__ == "__main__":
    unittest.main()
