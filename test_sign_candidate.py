import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

import sign_candidate as signer

SHA = "a" * 40
D = "sha256:" + "b" * 64
RUN = 25
SECRET_TEXT = b"synthetic-confidential-payload"


class Fixture:
    def __init__(self):
        actor = {"id": signer.OWNER}
        repo = {"id": signer.SOURCE_ID}
        self.run = {"id": RUN, "head_sha": SHA, "run_attempt": 1, "repository": repo,
                    "head_repository": repo, "actor": actor, "triggering_actor": actor,
                    "path": ".github/workflows/publish-release.yml", "event": "workflow_dispatch",
                    "head_branch": "main", "status": "completed", "conclusion": "success"}
        self.jobs = [{"name": name, "head_sha": SHA, "run_id": RUN, "run_attempt": 1,
                      "status": "completed", "conclusion": "success"} for name in signer.REQUIRED]
        self.artifact = {"id": 29, "name": f"unsigned-{SHA}-1", "expired": False, "digest": D, "size_in_bytes": 100}

    def contents(self, commit, file):
        assert commit == SHA
        return file.encode()

    def json(self, path):
        if path == f"actions/runs/{RUN}":
            return self.run
        if path == "git/ref/heads/main":
            return {"object": {"sha": SHA}}
        if path.endswith("/jobs?per_page=100"):
            return {"total_count": len(self.jobs), "jobs": self.jobs}
        if path.endswith("/artifacts?per_page=100"):
            return {"total_count": 1, "artifacts": [self.artifact]}
        raise AssertionError(path)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.policy = signer.workflow_hash(lambda file: self.fixture.contents(SHA, file))

    def select(self):
        return signer.select(self.fixture, RUN, D, self.policy)

    def test_exact_run(self):
        self.assertEqual(self.select(), (SHA, 1, self.fixture.artifact))

    def test_rejects_bad_ref_run_sha_fork_or_actor(self):
        for key, value in (("head_branch", "feature"), ("head_branch", "v1.0.0"), ("head_sha", "c" * 40),
                           ("head_repository", {"id": 0}), ("actor", {"id": 0}), ("triggering_actor", {"id": 0}),
                           ("path", ".github/workflows/untrusted.yml"), ("event", "pull_request"),
                           ("conclusion", "cancelled")):
            with self.subTest(key=key, value=value), patch.dict(self.fixture.run, {key: value}):
                with self.assertRaises(signer.Refused):
                    self.select()

    def test_rejects_incomplete_or_stale_ci(self):
        for key, value in (("status", "in_progress"), ("conclusion", "skipped"), ("conclusion", "cancelled"),
                           ("head_sha", "c" * 40), ("run_attempt", 2), ("run_id", 9)):
            with self.subTest(key=key, value=value), patch.dict(self.fixture.jobs[0], {key: value}):
                with self.assertRaises(signer.Refused):
                    self.select()
        self.fixture.jobs.pop()
        with self.assertRaises(signer.Refused):
            self.select()

    def test_rejects_changed_workflow_expired_or_swapped_artifact(self):
        with patch.object(self.fixture, "contents", return_value=b"changed"):
            with self.assertRaises(signer.Refused):
                self.select()
        for key, value in (("expired", True), ("digest", "sha256:" + "c" * 64)):
            with patch.dict(self.fixture.artifact, {key: value}), self.assertRaises(signer.Refused):
                self.select()

    def test_no_credential_or_safe_error_on_invalid_credential(self):
        with self.assertRaises(signer.Refused):
            signer.Github("")
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, {
            "RUNNER_TEMP": work, "CANDIDATE_RUN": str(RUN), "SOURCE_READ_TOKEN": SECRET_TEXT.decode(),
            "CANDIDATE_DIGEST": D, "SOURCE_WORKFLOW_SHA256": self.policy,
        }):
            with patch.object(signer.HTTP, "open", side_effect=RuntimeError(SECRET_TEXT.decode())):
                with self.assertRaises(SystemExit) as result, patch("sys.argv", ["sign_candidate.py", "verify"]):
                    signer.cli()
                self.assertEqual(str(result.exception), "Refused: verification, credentials or signing unavailable")


def make_image(path, sha):
    encode = lambda obj: json.dumps(obj).encode()
    records = {}

    def add(data):
        sha256 = signer.digest(data)
        records["blobs/sha256/" + sha256] = data
        return {"digest": "sha256:" + sha256, "size": len(data)}

    layer = add(SECRET_TEXT)
    rootfs = [layer["digest"]]
    config = add(encode({"architecture": "amd64", "os": "linux",
                         "rootfs": {"type": "layers", "diff_ids": rootfs}}))
    manifest = add(encode({"schemaVersion": 2, "layers": [layer], "config": config}))
    records["index.json"] = encode({"manifests": [manifest]})
    records["manifest.json"] = encode([{"Config": "blobs/sha256/" + config["digest"][7:],
                                       "Layers": ["blobs/sha256/" + layer["digest"][7:]],
                                       "RepoTags": [f"claimsmp-media-hub-offline:{sha}"]}])
    with tarfile.open(path, "w") as archive:
        for name, data in records.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return {"index": "sha256:" + signer.digest(records["index.json"]), "manifest": manifest["digest"],
            "config": config["digest"], "rootfs": rootfs}


class ArtifactTests(unittest.TestCase):
    def test_zip_extra_blob_or_traversal_is_rejected(self):
        for extra in ("../escape", "private-source.txt"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "files.zip"
                with zipfile.ZipFile(archive, "w") as zipped:
                    for name in signer.FILES | {extra}:
                        zipped.writestr(name, SECRET_TEXT)
                with self.assertRaises(signer.Refused):
                    signer.unpack(archive, root / "output")
                self.assertEqual(list((root / "output").iterdir()), [])

    def test_exact_payload_migrations_and_oci_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp)
            receipt = make_image(package / "image.tar", SHA)
            now = int(time.time())
            source = {"VERSION": b"1.0.0-alpha.1", "app/VERSION": b"1.0.0-alpha.1",
                      "app/Dockerfile": b"FROM scratch", "app/package-lock.json": b"{}",
                      "app/migrations/execute.js": b"migration", "updater/reviewed-migration-schema.sql": b"sql"}
            before = b"    restart: unless-stopped\n    depends_on:"
            source["compose.yaml"] = b'    restart: "no"\n    depends_on:'
            common = {"version": "1.0.0-alpha.1", "commit": SHA, "platform": "linux/amd64"}
            notes = dict(common, channel="alpha", agent_minimum="0.4.0", migration="app/migrations/execute.js",
                         schema_sha256=signer.digest(b"sql"), migration_entry_sha256=signer.digest(b"migration"))
            (package / "release-notes.json").write_text(json.dumps(notes))
            (package / "release.manifest").write_bytes(f"version=1.0.0-alpha.1\ncommit={SHA}\n".encode())
            (package / "source.bundle").write_bytes(SECRET_TEXT)
            records = {name: {"size": (package / name).stat().st_size,
                              "sha256": signer.file_digest(package / name), "location": "package"}
                       for name in ("source.bundle", "image.tar", "release-notes.json")}
            transfer = dict(common, format=1, base=None, image_id=receipt["config"], artifacts=records)
            (package / "package.json").write_text(json.dumps(transfer))
            receipt.update(common, format=1, package_sha256=signer.file_digest(package / "package.json"),
                           archive_sha256=records["image.tar"]["sha256"], builder=f"github-actions/{RUN}/1",
                           lock_sha256=signer.digest(b"{}"), recipe_sha256=signer.digest(b"FROM scratch"),
                           app_tree="d" * 40, built_at=now, expires=now + 60)
            (package / "receipt.json").write_text(json.dumps(receipt))
            baseline = {name: {"mode": 0o644, "sha256": signer.digest(contents)}
                        for name, contents in (("compose.yaml", before), ("README.md", b"r"),
                                               ("nginx.conf.example", b"n"))}
            after = dict(baseline)
            after["compose.yaml"] = {"mode": 0o644, "sha256": signer.digest(source["compose.yaml"])}
            after["scripts/staging/example.py"] = {"mode": 0o644, "sha256": signer.digest(b"example")}
            (package / "baseline.json").write_text(json.dumps(
                dict(format=1, baseline=signer.BASELINE, target=SHA, before=baseline, after=after)))

            class Api:
                def contents(self, commit, file):
                    return before if commit == signer.BASELINE else source[file]

                def json(self, path):
                    if path.startswith("git/commits/"):
                        return {"sha": SHA, "tree": {"sha": "c" * 40}}
                    return {"tree": [{"path": "app", "type": "tree", "sha": "d" * 40}]}

            with patch.object(signer.subprocess, "check_output",
                              return_value=f"{SHA} refs/heads/mediahub-transfer\n".encode()):
                signer.verify_candidate(Api(), package, SHA, RUN, 1, ["alpha"])
                with self.assertRaises(signer.Refused):
                    signer.verify_candidate(Api(), package, SHA, RUN, 1, ["stable"])
                with patch.dict(source, {"updater/reviewed-migration-schema.sql": b"changed"}):
                    with self.assertRaises(signer.Refused):
                        signer.verify_candidate(Api(), package, SHA, RUN, 1, ["alpha"])
                with (package / "image.tar").open("ab") as stream:
                    stream.write(b"altered")
                with self.assertRaises(signer.Refused):
                    signer.verify_candidate(Api(), package, SHA, RUN, 1, ["alpha"])

    def test_real_openssh_signatures_no_data_in_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_data = {}
            anchors = {}
            public_keys = {}
            for role in ("transfer", "release"):
                key = root / role
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
                key_data[role.upper() + "_SIGNING_KEY"] = key.read_text()
                public_keys[role] = key.with_suffix(".pub").read_bytes().split()[1]
                anchors[role] = root / (role + "-allowed")
                anchors[role].write_text("candidate " + key.with_suffix(".pub").read_text())
            package = root / "payload"
            package.mkdir()
            for filename, _, _, _ in signer.SIGNATURES:
                (package / filename).write_bytes(SECRET_TEXT)
            out = root / "result"
            with patch.dict(os.environ, key_data), patch.object(signer, "PUBLIC_KEYS", public_keys):
                signer.sign(package, out)
            self.assertFalse((out / "baseline.json.sig").exists())
            self.assertEqual({p.name for p in out.iterdir()}, {row[1] for row in signer.SIGNATURES})
            for filename, sig, namespace, role in signer.SIGNATURES:
                self.assertNotIn(SECRET_TEXT, (out / sig).read_bytes())
                subprocess.run(["ssh-keygen", "-Y", "verify", "-I", "candidate", "-f", anchors[role],
                                "-s", out / sig, "-n", namespace], input=(package / filename).read_bytes(),
                               capture_output=True, check=True)
            swapped = dict(TRANSFER_SIGNING_KEY=key_data["RELEASE_SIGNING_KEY"],
                           RELEASE_SIGNING_KEY=key_data["TRANSFER_SIGNING_KEY"])
            with patch.object(signer, "PUBLIC_KEYS", public_keys), patch.dict(os.environ, swapped):
                with self.assertRaisesRegex(signer.Refused, "approved purpose"):
                    signer.sign(package, root / "refused")
            self.assertEqual(list((root / "refused").iterdir()), [])


if __name__ == "__main__":
    unittest.main()
