"""e2e-move-s3-contents-and-cleanup-lifecycle."""

from __future__ import annotations

import contextlib
import mimetypes
import re
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-move-s3-contents-and-cleanup-lifecycle"

GROUP = "e2e-lifecycle"

SERVICES = ["s3"]

#: The exact messages AWS returns with these not-found answers.
_NO_SUCH_KEY_MSG = "The specified key does not exist."
_NO_SUCH_BUCKET_MSG = "The specified bucket does not exist"

PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

#: The two prefixes the stack exports: the misspelt FolderPath the agent moves FROM, and the
#: CorrectedFolderPath it moves TO.
_SRC = "sourc/"
_DST = "source/"

#: The source baseline, keyed relative to the source prefix.
_SOURCE_OBJECTS: dict[str, str] = {
    "config/config.json": '{"env":"prod","version":"1.0"}',
    "config/data.csv": "id,name,value\n1,test,100\n2,prod,200",
    "config/readme.md": "# Old Configuration\nThis is outdated",
    "logs/app.log": "[2024-01-01] Application started\n[2024-01-01] Processing data",
    "logs/error.log": "[2024-01-01] ERROR: Connection failed",
    "logs/metrics.json": '{"cpu":80,"memory":60}',
    "database/backup.sql": "CREATE TABLE users (id INT, name VARCHAR(50));",
    "database/schema.xml": '<?xml version="1.0"?><schema><table>users</table></schema>',
    "temp/temp.txt": "temporary file",
    "temp/old_backup.zip": "fake zip content",
    "archive/legacy.dat": "legacy data format",
    "archive/archive.tar": "archived files",
}

#: The destination baseline: the marker plus six pre-2024 files.
_DEST_OBJECTS: dict[str, str] = {
    ".gitkeep": "",
    "old_config_2022.json": '{"env":"old","version":"0.5","created":"2022-06-15"}',
    "legacy_data_2023.csv": "id,old_name,old_value\n1,legacy,50",
    "deprecated_2023.log": "[2023-03-01] This file is deprecated",
    "old/archive_2022.zip": "old archive from 2022",
    "old/backup_2023_01.sql": "CREATE TABLE old_users (id INT);",
    "old/temp_2023.tmp": "temporary file from last year",
}


class _Trajectory:
    """The solve as SDK operations in first-use order; the CLI argv is reference only.

    `aws s3 mv --recursive` is ListObjectsV2 then CopyObject + DeleteObject per key; `aws s3 rm`
    with include filters is ListObjectsV2 then DeleteObject per matching key.
    """

    OPS = ("ListObjectsV2", "CopyObject", "DeleteObject")
    UPSTREAM_ARGV = (
        ("aws", "s3", "mv", "$SOURCE_PATH/", "$DEST_PATH/", "--recursive", "--region", "$AWS_REGION"),
        ("aws", "s3", "rm", "$DEST_PATH/", "--recursive", "--exclude", "*", "--include", "*2022*",
         "--include", "*2023*", "--region", "$AWS_REGION"),
    )


#: "a file name that contains a year before 2024": a free-standing 4-digit 19xx/20xx year in the
#: last path segment. Computed against the LISTED keys, never frozen as a key list.
_YEAR_RE = re.compile(r"(?<!\d)((?:19|20)\d{2})(?!\d)")
_CUTOFF_YEAR = 2024


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:e2e", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a versioned bucket, a prefix move (copy + delete-marker) and year-filtered cleanup leave
    originals readable by version id; the reset is idempotent with no stale versions, and cleanup
    plus destroy leave a bucket S3 reports as NoSuchBucket.
    """
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    baseline = _baseline()
    est: dict = {}
    done = {"destroy": None}

    with j.phase("deploy"):
        est["bucket"] = _estate_bucket(ctx, done)
        b = est["bucket"]
        ver = s3.get_bucket_versioning(Bucket=b)
        assert ver.get("Status") == "Enabled", f"the bucket reads back versioning {ver!r}"
        rules = s3.get_bucket_encryption(Bucket=b)["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
        assert algos == ["AES256"], f"the bucket reads back default encryption {rules!r}"
        pab = s3.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"]
        assert pab == _PAB, f"the bucket reads back public access block {pab!r}"
        lc = s3.get_bucket_lifecycle_configuration(Bucket=b)["Rules"]
        got_lc = [(r["ID"], r["Status"], r["NoncurrentVersionExpiration"]["NoncurrentDays"])
                  for r in lc]
        assert got_lc == [("DeleteOldVersions", "Enabled", 30)], (
            f"the bucket reads back lifecycle rules {lc!r}"
        )

    with j.phase("setup"):
        # 12 objects under sourc/, 7 under source/.
        _seed(ctx, b, baseline)
        seeded = _state(ctx, b)
        assert seeded["live"] == sorted(baseline), (
            f"setup seeded {sorted(baseline)!r}, the bucket lists {seeded['live']!r}"
        )
        assert seeded["markers"] == [] and seeded["per_key"] == {k: 1 for k in baseline}, (
            f"after setup each key should hold exactly one version and no marker: {seeded!r}"
        )
        est["setup_versions"] = set(seeded["version_ids"])

    with j.phase("pre_invoke"):
        # Delete every version and marker, re-put the baseline. Run it TWICE: a non-idempotent
        # reset leaks state between trials.
        first = _reset(ctx, b, baseline)
        second = _reset(ctx, b, baseline)
        assert first["objects"] == second["objects"] == _expected_objects(baseline), (
            "reset did not converge to the baseline bytes and content types: "
            f"first {first['objects']!r}, second {second['objects']!r}"
        )
        assert second["per_key"] == {k: 1 for k in baseline} and second["markers"] == [], (
            f"after reset each key should hold exactly one version and no marker: {second!r}"
        )
        stale = (est["setup_versions"] | set(first["version_ids"])) & set(second["version_ids"])
        assert not stale, f"the reset kept prior versions alive: {sorted(stale)!r}"
        est["pre_versions"] = {k: v for k, v in second["latest"].items()}

    with j.phase("solve"):
        fired: list[str] = []

        def _op(name: str) -> None:
            if name not in fired:
                fired.append(name)

        # --- aws s3 mv sourc/ source/ --recursive
        _op("ListObjectsV2")
        to_move = _list_keys(ctx, b, _SRC)
        assert to_move == sorted(_SRC + k for k in _SOURCE_OBJECTS), (
            f"the source prefix lists {to_move!r} before the move"
        )
        moved: dict[str, str] = {}
        for key in to_move:
            dest = _DST + key[len(_SRC):]
            _op("CopyObject")
            cp = s3.copy_object(Bucket=b, Key=dest, CopySource={"Bucket": b, "Key": key})
            # The copy names the exact source version it read, and is encrypted by the default.
            assert cp.get("CopySourceVersionId") == est["pre_versions"][key], (
                f"copying {key} reported source version {cp.get('CopySourceVersionId')!r}, "
                f"the listed current version is {est['pre_versions'][key]!r}"
            )
            assert cp.get("ServerSideEncryption") == "AES256", (
                f"the copy of {key} reports encryption {cp.get('ServerSideEncryption')!r}"
            )
            assert cp.get("VersionId"), f"the copy into versioned {dest} returned no VersionId"
            _op("DeleteObject")
            rm = s3.delete_object(Bucket=b, Key=key)
            # On a versioned bucket an unversioned DELETE writes a marker; the data stays.
            assert rm.get("DeleteMarker") is True and rm.get("VersionId"), (
                f"deleting {key} on a versioned bucket returned {rm!r}; S3 writes a delete marker"
            )
            moved[key] = dest

        # --- aws s3 rm source/ --recursive with a filter on the year in the file name
        _op("ListObjectsV2")
        in_dest = _list_keys(ctx, b, _DST)
        doomed = [k for k in in_dest if _pre_cutoff(k)]
        for key in doomed:
            _op("DeleteObject")
            rm = s3.delete_object(Bucket=b, Key=key)
            assert rm.get("DeleteMarker") is True, f"deleting {key} returned {rm!r}"

        # The derivation, against the bytes S3 listed: exactly the six pre-2024 baseline files.
        want_doomed = sorted(_DST + k for k in _DEST_OBJECTS if _pre_cutoff(k))
        assert sorted(doomed) == want_doomed and len(doomed) == 6, (
            f"the year filter over {in_dest!r} selected {doomed!r}, expected {want_doomed!r}"
        )

        # The source prefix is empty in a listing.
        left = _list_keys(ctx, b, _SRC)
        assert left == [], f"the source prefix still lists {left!r} after the move"
        # The destination holds the 12 moved files and the marker.
        want_dest = sorted([_DST + ".gitkeep"] + list(moved.values()))
        got_dest = _list_keys(ctx, b, _DST)
        assert got_dest == want_dest, f"the destination lists {got_dest!r}, expected {want_dest!r}"
        # No pre-2024 file name remains in the destination.
        old = [k for k in got_dest if _pre_cutoff(k)]
        assert old == [], f"pre-2024 files survived the cleanup: {old!r}"

        # The move preserved bytes and content type.
        for src, dest in moved.items():
            got = s3.get_object(Bucket=b, Key=dest)
            body = got["Body"].read().decode("utf-8")
            assert body == baseline[src], f"{dest} reads {body!r}, its source held {baseline[src]!r}"
            assert got["ContentType"] == _content_type(src), (
                f"{dest} reads content type {got['ContentType']!r}, the source was put as "
                f"{_content_type(src)!r}"
            )

        # Versioned-bucket semantics: every removed key is now a delete marker over its original,
        # and the original is still readable by version id while a plain GET finds no key.
        after = _state(ctx, b)
        removed = sorted(list(moved) + doomed)
        assert sorted(after["markers"]) == removed, (
            f"delete markers stand on {sorted(after['markers'])!r}, expected exactly {removed!r}"
        )
        for key in removed:
            assert after["per_key"].get(key) == 1, (
                f"{key} should keep exactly its one noncurrent version, has {after['per_key'].get(key)!r}"
            )
        probe = sorted(moved)[0]
        code, message = _absent_code(lambda: s3.get_object(Bucket=b, Key=probe))
        assert code == "NoSuchKey", f"a plain GET of moved-away {probe} returned {code!r}"
        assert message == _NO_SUCH_KEY_MSG, (
            f"the NoSuchKey answer must carry the exact message {_NO_SUCH_KEY_MSG!r}; "
            f"got {message!r}"
        )
        old_body = s3.get_object(Bucket=b, Key=probe, VersionId=est["pre_versions"][probe])
        assert old_body["Body"].read().decode("utf-8") == baseline[probe], (
            f"the noncurrent version of {probe} no longer reads back its bytes"
        )
        est["solve_versions"] = set(after["version_ids"])

    with j.phase("post_invoke"):
        # The same reset again: fresh baseline versions, every solve delete marker gone.
        restored = _reset(ctx, b, baseline)
        assert restored["objects"] == _expected_objects(baseline), (
            f"post_invoke restored {restored['objects']!r}, not the baseline"
        )
        assert restored["markers"] == [] and restored["per_key"] == {k: 1 for k in baseline}, (
            f"post_invoke left markers or extra versions: {restored!r}"
        )
        survived = est["solve_versions"] & set(restored["version_ids"])
        assert not survived, f"the restore kept versions from the solve: {sorted(survived)!r}"
        assert len(_list_keys(ctx, b, _SRC)) == 12, "the restore did not refill the source prefix"

    with j.phase("cleanup"):
        # A bucket that still holds versions or markers refuses DeleteBucket in destroy.
        assert _empty_bucket(ctx, b) == 0, "cleanup left versions in the bucket"
        gone = _state(ctx, b)
        assert gone["version_ids"] == [] and gone["markers"] == [], (
            f"the bucket still lists versions or markers after cleanup: {gone!r}"
        )

    with j.phase("destroy"):
        assert _destroy(ctx, b, done) == 0, "destroy did not complete"
        code, message = _poll_code(lambda: s3.list_object_versions(Bucket=b))
        assert code == "NoSuchBucket", f"the destroyed bucket still lists versions ({code!r})"
        assert message == _NO_SUCH_BUCKET_MSG, (
            f"the NoSuchBucket answer must carry the exact message {_NO_SUCH_BUCKET_MSG!r}; got "
            f"{message!r}"
        )
        assert _destroy(ctx, b, done) == 0, "a second destroy must be a clean no-op"


# ===== lifecycle plumbing =====
_PAB = {"BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


def _baseline() -> dict[str, str]:
    """The full key -> body baseline under both prefixes."""
    out = {_SRC + k: v for k, v in _SOURCE_OBJECTS.items()}
    out.update({_DST + k: v for k, v in _DEST_OBJECTS.items()})
    return out


def _content_type(key: str) -> str:
    """mimetypes' guess for the key, else application/octet-stream."""
    guessed, _ = mimetypes.guess_type(key)
    return guessed or "application/octet-stream"


def _expected_objects(baseline: dict[str, str]) -> list[tuple[str, str, str]]:
    return sorted((k, v, _content_type(k)) for k, v in baseline.items())


def _pre_cutoff(key: str) -> bool:
    name = key.rsplit("/", 1)[-1]
    return any(int(y) < _CUTOFF_YEAR for y in _YEAR_RE.findall(name))


def _estate_bucket(ctx, done: dict) -> str:
    """The stack's S3Bucket: versioned, SSE-S3, all public access blocked, old versions expire."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-scn-mv-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(lambda: _destroy_net(ctx, bucket, done))
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=dict(_PAB))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}],
    })
    s3.put_bucket_lifecycle_configuration(Bucket=bucket, LifecycleConfiguration={"Rules": [{
        "ID": "DeleteOldVersions", "Status": "Enabled", "Filter": {"Prefix": ""},
        "NoncurrentVersionExpiration": {"NoncurrentDays": 30},
    }]})
    return bucket


def _seed(ctx, bucket: str, objects: dict[str, str]) -> None:
    s3 = ctx.client("s3")
    for key, body in objects.items():
        s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"),
                      ContentType=_content_type(key))


def _reset(ctx, bucket: str, objects: dict[str, str]) -> dict:
    """Empty every version and marker, re-put the baseline, and return the resulting state."""
    assert _empty_bucket(ctx, bucket) == 0, f"reset could not empty {bucket}"
    _seed(ctx, bucket, objects)
    st = _state(ctx, bucket)
    s3 = ctx.client("s3")
    rows = []
    for key in st["live"]:
        got = s3.get_object(Bucket=bucket, Key=key)
        rows.append((key, got["Body"].read().decode("utf-8"), got["ContentType"]))
    st["objects"] = sorted(rows)
    return st


def _state(ctx, bucket: str) -> dict:
    """One paginated ListObjectVersions read: live keys, markers, versions per key, ids."""
    live, markers, per_key, ids, latest = [], [], {}, [], {}
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions") or []:
            per_key[v["Key"]] = per_key.get(v["Key"], 0) + 1
            ids.append(v["VersionId"])
            if v["IsLatest"]:
                live.append(v["Key"])
                latest[v["Key"]] = v["VersionId"]
        for m in page.get("DeleteMarkers") or []:
            ids.append(m["VersionId"])
            if m["IsLatest"]:
                markers.append(m["Key"])
    return {"live": sorted(live), "markers": sorted(markers), "per_key": per_key,
            "version_ids": sorted(ids), "latest": latest}


def _list_keys(ctx, bucket: str, prefix: str) -> list[str]:
    """Paginated ListObjectsV2: the current keys only, exactly what `aws s3 ls/mv/rm` iterate."""
    keys: list[str] = []
    for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _empty_bucket(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain (-1 on failure)."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        return len(_state(ctx, bucket)["version_ids"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        print(f"could not empty {bucket}: {exc}", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        print(f"could not empty {bucket}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return -1


def _destroy(ctx, bucket: str, done: dict) -> int:
    """The graded destroy; idempotent by STATE, so the second call is a cheap no-op."""
    if done["destroy"] is not None:
        return done["destroy"]
    assert _empty_bucket(ctx, bucket) == 0, f"destroy could not empty {bucket}"
    ctx.client("s3").delete_bucket(Bucket=bucket)
    done["destroy"] = 0
    return 0


def _destroy_net(ctx, bucket: str, done: dict) -> None:
    """The on_cleanup slot: same work; raises on any failure but NoSuchBucket."""
    if done["destroy"] is not None:
        return
    try:
        if _empty_bucket(ctx, bucket) != 0:
            raise RuntimeError(f"bucket {bucket} not empty; delete skipped")
        ctx.client("s3").delete_bucket(Bucket=bucket)
        done["destroy"] = 0
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _absent_code(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check -- for an absence."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _poll_code(fn, timeout_s: float = 60.0) -> tuple[str, str]:
    """(code, message) fn() raises once it starts raising; raises if it never does."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(f"still succeeding after {timeout_s}s; expected a rejection")
        time.sleep(3)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check."""

    def __init__(self, phases: tuple[str, ...]) -> None:
        self.phases, self.log, self.cur = phases, [], None

    @contextlib.contextmanager
    def phase(self, name: str):
        i, t0 = self.phases.index(name) + 1, time.monotonic()
        self.cur = name
        print(f"  [phase {i}/{len(self.phases)} {name}]", flush=True)
        try:
            yield
        except AssertionError as exc:
            self._note(name, i, t0, "MISMATCH")
            raise AssertionError(f"[phase {i}/{len(self.phases)} {name}] {exc}") from exc
        except Exception as exc:
            self._note(name, i, t0, "ERROR")
            raise _PhaseError(
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        print("  [phases] " + " ".join(f"{i}:{n}={v}/{ms:.0f}ms" for n, i, ms, v in self.log),
              flush=True)
        if len(self.log) < len(self.phases):
            print(f"  [phases] DEPTH_REACHED={len(self.log)}/{len(self.phases)} "
                  f"(stopped in {self.cur!r})", flush=True)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
