"""Verify and sign one explicitly selected private Media Hub candidate."""
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE = "MYNTAX107/ClaimSMP-Media-Hub"
SOURCE_ID = 1481911745
OWNER = 167715327
API = "https://api.github.com"
SHA = r"[0-9a-f]{40}"
HASH = r"[0-9a-f]{64}"
DIGEST = "sha256:" + HASH
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)(?:\.[0-9A-Za-z-]+)*)?"
MIB = 1024 ** 2
LIMIT = 2 ** 31
WORKFLOWS = ("publish-release", "app-checks", "updater-tests", "migration-tests",
             "approval-tests", "staging-release-engineering", "staging-031-checks")
JOBS = {
    "application": {"checks"},
    "updater": {"cli", "container-cycle", "migration-drafts", "systemd-startup"},
    "migration": {"migrations"},
    "approval": {"approval-tests"},
    "staging": {"package", "release-evidence", "database", "regression", "historical",
                "docker-restart", "phase2-restore", "phase2-containerd", "phase2-webauthn"},
    "historical": {"checks", "network-policy", "offline"},
}
REQUIRED = {"package"} | {f"{suite} / {job}" for suite, jobs in JOBS.items() for job in jobs}
FILES = {"image.tar", "source.bundle", "package.json", "receipt.json", "release.manifest",
         "baseline.json", "release-notes.json"}
BASELINE = "3d3dff02bc408a7f8dbbdbd6f49f11cfbca22f82"
PUBLIC_KEYS = {
    "transfer": b"AAAAC3NzaC1lZDI1NTE5AAAAIDuDzCAISWW6lq+KzrDcaxi466z/qeUysiriAyYualJY",
    "release": b"AAAAC3NzaC1lZDI1NTE5AAAAIADS0+Kyj4yc94jEz89SgMm66M5FL0FMH2ZBNvjlcTIL",
}
SIGNATURES = (
    ("package.json", "package.json.sig", "claimsmp-staging-package-v1", "transfer"),
    ("receipt.json", "receipt.transfer.sig", "claimsmp-offline-candidate-v1", "transfer"),
    ("receipt.json", "receipt.release.sig", "claimsmp-offline-candidate-v1", "release"),
    ("release.manifest", "release.manifest.sig", "claimsmp-media-hub", "release"),
)


class Refused(ValueError):
    """Fixed, public-safe error."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON property")
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


HTTP = urllib.request.build_opener(NoRedirect())


class Github:
    def __init__(self, token):
        require(bool(token), "Source read credential missing")
        self.token = token

    def request(self, path):
        return HTTP.open(urllib.request.Request(
            API + "/repos/" + SOURCE + "/" + path,
            headers={"Authorization": "Bearer " + self.token,
                     "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"}), timeout=60)

    def json(self, path):
        with self.request(path) as response:
            data = response.read(16 * MIB + 1)
        require(len(data) <= 16 * MIB, "API response exceeds limit")
        return decode(data)

    def contents(self, commit, path):
        obj = self.json(f"contents/{path}?ref={commit}")
        require(obj["type"] == "file" and obj["encoding"] == "base64", "Expected Git source file")
        return base64.b64decode("".join(obj["content"].splitlines()), validate=True)

    def download(self, artifact_id, path):
        try:
            self.request(f"actions/artifacts/{artifact_id}/zip").close()
        except urllib.error.HTTPError as error:
            location = error.headers.get("Location", "")
            code = error.code
            error.close()
            target = urllib.parse.urlsplit(location)
            require(code == 302 and target.scheme == "https" and target.port in (None, 443)
                    and target.username is None and target.password is None and target.hostname
                    and target.hostname.endswith((".blob.core.windows.net", ".actions.githubusercontent.com")),
                    "Unexpected artifact download redirect")
        else:
            raise Refused("Artifact download redirect missing")
        # No Authorization header and no second redirect on the storage request.
        with HTTP.open(location, timeout=90) as response, path.open("xb") as out:
            size = 0
            checksum = hashlib.sha256()
            while chunk := response.read(MIB):
                size += len(chunk)
                require(size < LIMIT, "Artifact exceeds limit")
                checksum.update(chunk)
                out.write(chunk)
        return "sha256:" + checksum.hexdigest()


def workflow_hash(read):
    return digest(b"".join(name.encode() + b":" + digest(read(f".github/workflows/{name}.yml")).encode()
                           + b"\n" for name in WORKFLOWS))


def select(github, run_id, expected_digest, policy):
    require(type(run_id) is int and run_id > 0 and re.fullmatch(DIGEST, expected_digest)
            and re.fullmatch(HASH, policy), "Candidate authorization or workflow policy missing")
    run = github.json(f"actions/runs/{run_id}")
    sha, attempt = run["head_sha"], run["run_attempt"]
    require(run["id"] == run_id and re.fullmatch(SHA, sha) and type(attempt) is int and attempt > 0
            and run["path"] == ".github/workflows/publish-release.yml"
            and run["repository"]["id"] == run["head_repository"]["id"] == SOURCE_ID
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER
            and run["status"] == "completed" and run["conclusion"] == "success",
            "Source run is not an authorized completed main run")
    require(github.json("git/ref/heads/main")["object"]["sha"] == sha, "Candidate is no longer main")
    require(workflow_hash(lambda file: github.contents(sha, file)) == policy, "Source workflow policy differs")
    listing = github.json(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = listing["jobs"]
    require(listing["total_count"] == len(jobs) == len(REQUIRED)
            and {job["name"] for job in jobs} == REQUIRED, "Required CI jobs missing or ambiguous")
    require(all(job["head_sha"] == sha and job["run_id"] == run_id and job["run_attempt"] == attempt
                and job["status"] == "completed" and job["conclusion"] == "success" for job in jobs),
            "CI jobs do not match the authorized attempt")
    listing = github.json(f"actions/runs/{run_id}/artifacts?per_page=100")
    require(listing["total_count"] == len(listing["artifacts"]), "Incomplete artifact listing")
    choices = [item for item in listing["artifacts"] if item["name"] == f"unsigned-{sha}-{attempt}"]
    require(len(choices) == 1, "Candidate artifact missing or ambiguous")
    item = choices[0]
    require(item["expired"] is False and item["digest"] == expected_digest
            and type(item["id"]) is int and item["id"] > 0
            and 0 < item["size_in_bytes"] < LIMIT, "Candidate artifact does not match approval")
    return sha, attempt, item


def unpack(archive, target):
    target.mkdir(mode=0o700)
    with zipfile.ZipFile(archive) as zipped:
        entries = zipped.infolist()
        require(len(entries) == len(FILES) and {e.filename for e in entries} == FILES,
                "Unexpected candidate ZIP entries")
        require(sum(entry.file_size for entry in entries) < LIMIT * 2, "Unpacked candidate exceeds limit")
        for entry in entries:
            max_size = LIMIT if entry.filename in {"image.tar", "source.bundle"} else 2 * MIB
            require(0 < entry.file_size < max_size and not entry.is_dir()
                    and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                    "Unexpected candidate ZIP entry type or size")
            with zipped.open(entry) as stream, (target / entry.filename).open("xb") as dest:
                shutil.copyfileobj(stream, dest)


def verify_image(path, sha, receipt):
    with tarfile.open(path, "r:") as archive:
        members = archive.getmembers()
        names = {member.name for member in members}
        require(len(names) == len(members) and all(
            member.isfile() or member.isdir() for member in members), "Unexpected OCI entries")

        def read(name, metadata=True, expected=None, size=None):
            member = archive.getmember(name)
            require(member.isfile() and (size is None or member.size == size), "Invalid OCI member")
            with archive.extractfile(member) as stream:
                if not metadata:
                    require("sha256:" + hashlib.file_digest(stream, "sha256").hexdigest() == expected,
                            "OCI layer digest differs")
                    return None
                require(member.size < 2 * MIB, "OCI metadata exceeds limit")
                raw = stream.read()
            require(expected is None or "sha256:" + digest(raw) == expected, "OCI metadata digest differs")
            return decode(raw)

        def blob(digest_value):
            require(re.fullmatch(DIGEST, digest_value), "Invalid OCI digest")
            return "blobs/sha256/" + digest_value[7:]

        def descriptor(ref, metadata=True):
            require("urls" not in ref and "data" not in ref and type(ref["size"]) is int,
                    "Unexpected OCI descriptor")
            return read(blob(ref["digest"]), metadata, ref["digest"], ref["size"])

        index = read("index.json", expected=receipt["index"])
        root, = index["manifests"]
        platform = {"os": "linux", "architecture": "amd64"}
        require(all(root.get("platform", platform).get(key) == value for key, value in platform.items())
                and root["digest"] == receipt["manifest"], "Wrong OCI manifest or platform")
        manifest = descriptor(root)
        require(manifest["schemaVersion"] == 2 and manifest["config"]["digest"] == receipt["config"],
                "Wrong OCI image ID")
        config = descriptor(manifest["config"])
        require(all(config.get(key) == value for key, value in platform.items())
                and config["rootfs"]["type"] == "layers" and config["rootfs"]["diff_ids"] == receipt["rootfs"]
                and len(manifest["layers"]) == len(receipt["rootfs"]) <= 128 and bool(receipt["rootfs"])
                and all(re.fullmatch(DIGEST, value) for value in receipt["rootfs"]),
                "Wrong OCI image platform or RootFS")
        tag = f"claimsmp-media-hub-offline:{sha}"
        legacy, = read("manifest.json")
        require(legacy["Config"] == blob(receipt["config"]) and legacy["RepoTags"] == [tag]
                and legacy["Layers"] == [blob(layer["digest"]) for layer in manifest["layers"]],
                "Legacy image identity differs")
        annotations = root.get("annotations", {})
        require(annotations.get("io.containerd.image.name", tag) in (tag, "docker.io/library/" + tag)
                and annotations.get("org.opencontainers.image.ref.name", tag) in (tag, sha),
                "OCI import reference differs")
        expanded = 0
        for layer, expected_diff in zip(manifest["layers"], receipt["rootfs"], strict=True):
            descriptor(layer, metadata=False)
            with archive.extractfile(archive.getmember(blob(layer["digest"]))) as stream:
                # The Docker save contract supports plain and gzip layers. Fail closed on other codecs.
                compressed = stream.read(2) == b"\x1f\x8b"
                stream.seek(0)
                raw = gzip.GzipFile(fileobj=stream) if compressed else stream
                checksum = hashlib.sha256()
                while chunk := raw.read(MIB):
                    expanded += len(chunk)
                    require(expanded < 8 * LIMIT, "OCI expanded layers exceed limit")
                    checksum.update(chunk)
                require("sha256:" + checksum.hexdigest() == expected_diff, "OCI RootFS diff ID differs")


def verify_candidate(github, package, sha, run_id, attempt, channels):
    def source(name):
        return github.contents(sha, name)

    version = source("VERSION").decode("ascii").strip()
    require(re.fullmatch(VERSION, version) and source("app/VERSION").decode("ascii").strip() == version,
            "Source versions differ")
    channel = version.split("-", 1)[1].split(".")[0] if "-" in version else "stable"
    require(channel in channels and set(channels) <= {"stable", "alpha", "beta", "rc"},
            "Source release channel is not authorized")
    expected = {"commit": sha, "version": version, "platform": "linux/amd64"}
    raw = (package / "package.json").read_bytes()
    transfer = decode(raw)
    require(set(transfer) == {"format", "commit", "version", "platform", "base", "image_id", "artifacts"}
            and all(transfer[key] == value for key, value in expected.items())
            and type(transfer["format"]) is int and transfer["format"] == 1 and transfer["base"] is None
            and set(transfer["artifacts"]) == {"image.tar", "source.bundle", "release-notes.json"},
            "Wrong package identity")
    for filename, record in transfer["artifacts"].items():
        path = package / filename
        require(set(record) == {"size", "sha256", "location"} and record["location"] == "package"
                and type(record["size"]) is int and path.stat().st_size == record["size"]
                and file_digest(path) == record["sha256"], "Package payload differs")

    receipt = decode((package / "receipt.json").read_bytes())
    require(set(receipt) == {*expected, "format", "package_sha256", "archive_sha256", "config",
                             "builder", "lock_sha256", "recipe_sha256", "app_tree", "built_at", "expires",
                             "index", "manifest", "rootfs"}
            and all(receipt[key] == value for key, value in expected.items())
            and type(receipt["format"]) is int and receipt["format"] == 1
            and receipt["package_sha256"] == digest(raw)
            and receipt["archive_sha256"] == transfer["artifacts"]["image.tar"]["sha256"]
            and receipt["config"] == transfer["image_id"]
            and receipt["builder"] == f"github-actions/{run_id}/{attempt}"
            and receipt["lock_sha256"] == digest(source("app/package-lock.json"))
            and receipt["recipe_sha256"] == digest(source("app/Dockerfile")), "Wrong candidate receipt")
    source_commit = github.json(f"git/commits/{sha}")
    tree = github.json("git/trees/" + source_commit["tree"]["sha"])
    app, = [item for item in tree["tree"] if item["path"] == "app" and item["type"] == "tree"]
    require(source_commit["sha"] == sha and receipt["app_tree"] == app["sha"]
            and type(receipt["built_at"]) is int and type(receipt["expires"]) is int
            and receipt["built_at"] <= time.time() < receipt["expires"]
            and 0 < receipt["expires"] - receipt["built_at"] <= 30 * 86400,
            "Source tree or validity interval differs")

    notes = decode((package / "release-notes.json").read_bytes())
    require(all(notes[key] == value for key, value in expected.items())
            and notes["channel"] == channel and notes["agent_minimum"] == "0.4.0"
            and notes["migration"] == "app/migrations/execute.js"
            and notes["migration_entry_sha256"] == digest(source("app/migrations/execute.js"))
            and notes["schema_sha256"] == digest(source("updater/reviewed-migration-schema.sql")),
            "Release migration metadata differs")
    baseline = decode((package / "baseline.json").read_bytes())
    require(set(baseline) == {"format", "baseline", "target", "before", "after"}
            and baseline["format"] == 1 and baseline["baseline"] == BASELINE and baseline["target"] == sha
            and set(baseline["before"]) <= set(baseline["after"])
            and all(re.fullmatch(r"[a-zA-Z0-9_./-]+", file)
                    and all(part not in ("", ".", "..") for part in file.split("/"))
                    and (file in {"compose.yaml", "README.md", "nginx.conf.example"} or file.startswith("scripts/"))
                    and meta["mode"] in (0o644, 0o755) and re.fullmatch(HASH, meta["sha256"])
                    for mapping in (baseline["before"], baseline["after"]) for file, meta in mapping.items()),
            "Unexpected baseline transition")
    before, after = baseline["before"], baseline["after"]
    require({"compose.yaml", "README.md", "nginx.conf.example"} <= before.keys()
            and all(before[name] == after[name] for name in before if name != "compose.yaml")
            and all(name.startswith("scripts/staging/") for name in after.keys() - before.keys())
            and bool(after.keys() - before.keys()), "Invalid baseline file scope")
    old_compose = github.contents(BASELINE, "compose.yaml")
    new_compose = source("compose.yaml")
    previous = b"    restart: unless-stopped\n    depends_on:"
    require(old_compose.count(previous) == 1
            and new_compose == old_compose.replace(previous, b'    restart: "no"\n    depends_on:')
            and before["compose.yaml"] == {"mode": 0o644, "sha256": digest(old_compose)}
            and after["compose.yaml"] == {"mode": 0o644, "sha256": digest(new_compose)},
            "Unexpected baseline Compose transition")
    require((package / "release.manifest").read_bytes() == f"version={version}\ncommit={sha}\n".encode(),
            "Wrong release manifest")
    heads = subprocess.check_output(
        ["git", "bundle", "list-heads", str(package / "source.bundle")], stderr=subprocess.DEVNULL, timeout=20)
    require(heads == f"{sha} refs/heads/mediahub-transfer\n".encode(), "Source bundle points to another commit")
    verify_image(package / "image.tar", sha, receipt)


def sign(package, output):
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        keys = {}
        for role in ("transfer", "release"):
            secret = os.environ.pop(role.upper() + "_SIGNING_KEY", "")
            require(bool(secret), "Signing credential missing")
            key = Path(work) / role
            key.touch(mode=0o600)
            key.write_text(secret.rstrip("\n") + "\n")
            try:
                public = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", key],
                                                 stderr=subprocess.DEVNULL, timeout=20).split()
            except subprocess.CalledProcessError:
                raise Refused("Automation credential requires an unencrypted OpenSSH private key") from None
            require(public[0] == b"ssh-ed25519", "Unexpected signing key type")
            require(public[1] == PUBLIC_KEYS[role], "Signing key does not match approved purpose")
            keys[role] = (key, public[1])
        require(keys["release"][1] != keys["transfer"][1], "Signing keys must be distinct")
        for filename, signature, namespace, role in SIGNATURES:
            with (package / filename).open("rb") as payload, (output / signature).open("xb") as result:
                subprocess.run(["ssh-keygen", "-Y", "sign", "-f", keys[role][0], "-n", namespace],
                               stdin=payload, stdout=result, stderr=subprocess.DEVNULL, check=True, timeout=30)
            require(0 < (output / signature).stat().st_size < 4096, "Unexpected signature size")


def main():
    os.umask(0o077)
    temp = Path(os.environ["RUNNER_TEMP"])
    if sys.argv[1:] == ["verify"]:
        github = Github(os.environ.pop("SOURCE_READ_TOKEN", ""))
        run_id = int(os.environ["CANDIDATE_RUN"])
        expected = os.environ["CANDIDATE_DIGEST"]
        sha, attempt, item = select(github, run_id, expected, os.environ["SOURCE_WORKFLOW_SHA256"])
        with tempfile.TemporaryDirectory(dir=temp) as work:
            archive = Path(work) / "candidate.zip"
            require(github.download(item["id"], archive) == expected, "Downloaded ZIP digest differs")
            unpack(archive, temp / "candidate")
        verify_candidate(github, temp / "candidate", sha, run_id, attempt, os.environ["RELEASE_CHANNELS"].split(","))
        require(github.json("git/ref/heads/main")["object"]["sha"] == sha, "Candidate main changed during verification")
        print("Candidate checks passed")
    elif sys.argv[1:] == ["sign"]:
        sign(temp / "candidate", temp / "signatures")
        print("Detached signatures produced")
    else:
        raise Refused("Unexpected command")


def cli():
    try:
        main()
    except Refused as error:
        sys.exit(f"Refused: {error}")
    except Exception:
        # Never echo HTTP URLs, artifact metadata, stderr, or malformed input.
        sys.exit("Refused: verification, credentials or signing unavailable")


if __name__ == "__main__":
    cli()
