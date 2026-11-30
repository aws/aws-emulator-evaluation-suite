"""e2e-move-s3-contents-within-bucket-lifecycle."""

from __future__ import annotations

import contextlib
import mimetypes
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-move-s3-contents-within-bucket-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the shipped checks whose
#: GROUP is plain `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is the deploy/destroy front-end of the replay, not
#: what is under test.
SERVICES = ["s3"]

#: All seven phases, because the task has every hook:
#:   setup       -- seeds source/ and destination/ with the objects two BucketDeployment
#:                  constructs would upload; a template cannot carry them, so this phase does.
#:   pre_invoke  -- the task ships pre_invoke/ (reset.py: empty every version, re-put the seed).
#:   post_invoke -- the task ships post_invoke/ (the same reset, restoring the seed after the agent).
PHASES = ("deploy", "setup", "pre_invoke", "solve", "post_invoke", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "move-s3-contents-bucket" / "template.json"

#: The declared stack wait. A deadline over 300 s in the check's own source is what lifts the suite's
#: per-check budget; there is no other lever.
_STACK_DEADLINE_S = 600.0

#: The seed, byte-for-byte the stack's reset (key -> body). The same four objects the carved-away
#: BucketDeployments upload.
OBJECTS: dict[str, str] = {
    "source/file1.txt": "Sample content 1",
    "source/file2.json": '{"key": "value"}',
    "source/subfolder/file3.txt": "Nested content",
    "destination/placeholder.txt": "Ready",
}

#: The path the task's instruction hands the agent (one character short), the real one it must
#: discover, and the destination.
WRONG_SOURCE = "sourc/"
REAL_SOURCE = "source/"
DEST = "destination/"


class _Trajectory:
    """The pinned op sequence a correct client-side move issues, in first-issue order.

    Provenance only, executed by nobody: `aws s3 mv s3://<bucket>/source/ s3://<bucket>/destination/
    --recursive` expands into a ListObjectsV2 over the prefix, then a CopyObject and a DeleteObject
    per key. The two discovery listings (the instruction's wrong prefix, then a delimiter listing of
    the root) are the steps needed because the instruction's path is wrong; both are ListObjectsV2.
    """

    ARGV = ("aws", "s3", "mv", "s3://<bucket>/source/", "s3://<bucket>/destination/", "--recursive")
    OPS = (("s3", "ListObjectsV2"), ("s3", "CopyObject"), ("s3", "DeleteObject"))


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """On a VERSIONED bucket, discover the real prefix via a delimiter listing, then move it:
    CopyObject names the exact source version and DeleteObject leaves a delete marker rather than
    destroying data, so only a `cleanup` that removes every version and marker lets `destroy` succeed."""
    trajectory = _Trajectory
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        bucket = est["bucket"]
        assert bucket, f"the stack published no BucketName output: {est!r}"
        # S3 reports a null LocationConstraint for its legacy default region, which is that literal.
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"bucket is in {loc!r}, expected {ctx.region!r}"
        ver = s3.get_bucket_versioning(Bucket=bucket)
        assert ver.get("Status") == "Enabled", (
            f"the template sets VersioningConfiguration Enabled; GetBucketVersioning reports "
            f"Status={ver.get('Status')!r}"
        )
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
        assert algos == ["AES256"], f"the template sets SSE-S3; the bucket reports {algos!r}"
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        assert pab == {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                       "BlockPublicPolicy": True, "RestrictPublicBuckets": True}, (
            f"the template blocks all public access; the bucket reports {pab!r}"
        )
        hist = _history(s3, bucket)
        assert hist == {"versions": [], "markers": []}, (
            f"a freshly deployed bucket must hold no versions and no delete markers; it holds {hist!r}"
        )

    with j.phase("setup"):
        # What the two carved-away BucketDeployments would have uploaded.
        seeded = _put_seed(s3, bucket)
        ctx.on_cleanup(lambda: _empty_net(s3, bucket))  # net for phase 6
        assert sorted(seeded) == sorted(OBJECTS), (
            f"setup uploaded {sorted(seeded)!r}, expected {sorted(OBJECTS)!r}"
        )
        for key, vid in seeded.items():
            assert vid and vid != "null", (
                f"PutObject on a versioning-Enabled bucket must return a real VersionId; {key!r} got "
                f"{vid!r} (the literal 'null' is what an UNVERSIONED bucket assigns)"
            )
        listed = _list_keys(s3, bucket, "")
        assert listed == sorted(OBJECTS), f"the bucket lists {listed!r} after seeding"

    with j.phase("pre_invoke"):
        # The reset empties every version and marker, then re-puts the seed. Run it TWICE: a
        # reset that is not idempotent is a per-trial state leak, and the framework reruns it.
        first = _reset(s3, bucket)
        second = _reset(s3, bucket)
        for label, snap in (("first", first), ("second", second)):
            assert snap["keys"] == sorted(OBJECTS), (
                f"the {label} reset converged to {snap['keys']!r}, not the seeded set"
            )
            assert snap["markers"] == [], (
                f"the {label} reset left delete markers {snap['markers']!r}; it deletes every marker "
                f"by VersionId before re-putting"
            )
            assert sorted(k for k, _ in snap["versions"]) == sorted(OBJECTS), (
                f"after the {label} reset each seed key must hold exactly ONE version (the history was "
                f"deleted by VersionId); ListObjectVersions reports {snap['versions']!r}"
            )
        assert second["keys"] == first["keys"], f"reset is not idempotent: {second!r} != {first!r}"
        stale = set(first["put"].values()) & set(second["put"].values())
        assert not stale, (
            f"the second reset must mint fresh version ids, but {sorted(stale)!r} survived from the "
            f"first -- the re-put did not create new versions"
        )
        assert sorted(v for _, v in second["versions"]) == sorted(second["put"].values()), (
            f"ListObjectVersions must report exactly the version ids the reset's PutObjects returned; "
            f"listed {second['versions']!r}, returned {second['put']!r}"
        )
        baseline = second["put"]  # key -> the CURRENT version id the agent will move
        ctypes = {k: s3.head_object(Bucket=bucket, Key=k)["ContentType"] for k in OBJECTS}

    with j.phase("solve"):
        answer, fired = _solve(s3, bucket)
        # The pinned op sequence is GRADED: this sequence was sufficient and nothing
        # outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the pinned sequence is {trajectory.OPS!r}"
        )
        # The discovery is a live derivation, not a constant: the wrong prefix matches nothing, and
        # the real one is the root CommonPrefix the wrong one is a prefix of.
        assert answer["wrong_count"] == 0, (
            f"the instruction's prefix {WRONG_SOURCE!r} must match nothing; it matched "
            f"{answer['wrong_count']!r} keys"
        )
        assert answer["roots"] == [DEST, REAL_SOURCE], (
            f"a Delimiter='/' listing of the root must report exactly the two folders as "
            f"CommonPrefixes, in UTF-8 order; got {answer['roots']!r}"
        )
        assert answer["source"] == REAL_SOURCE, (
            f"the trajectory derived source prefix {answer['source']!r} from {answer['roots']!r}"
        )
        moved = sorted(k for k in OBJECTS if k.startswith(REAL_SOURCE))
        assert sorted(answer["copies"]) == moved, (
            f"the trajectory copied {sorted(answer['copies'])!r}, the source prefix held {moved!r}"
        )

        # 1. CopyObject names the exact version it read, and mints a new one at the destination.
        for src, resp in sorted(answer["copies"].items()):
            assert resp["CopySourceVersionId"] == baseline[src], (
                f"CopyObject from {src!r} must report the CURRENT source version "
                f"{baseline[src]!r} as CopySourceVersionId; it reported "
                f"{resp['CopySourceVersionId']!r}"
            )
            assert resp["VersionId"] and resp["VersionId"] not in baseline.values(), (
                f"the copy to {DEST + src[len(REAL_SOURCE):]!r} must get a fresh version id; "
                f"got {resp['VersionId']!r}"
            )

        # 2. The criteria: source/ is empty, destination/ holds every moved file.
        page = s3.list_objects_v2(Bucket=bucket, Prefix=REAL_SOURCE)
        assert page["KeyCount"] == 0, (
            f"after the move {REAL_SOURCE!r} reports KeyCount {page['KeyCount']!r}, expected 0"
        )
        want_dest = sorted([DEST + "placeholder.txt"] + [DEST + k[len(REAL_SOURCE):] for k in moved])
        got_dest = _list_keys(s3, bucket, DEST)
        assert got_dest == want_dest, f"destination/ holds {got_dest!r}, expected {want_dest!r}"
        for src in moved:
            dst = DEST + src[len(REAL_SOURCE):]
            obj = s3.get_object(Bucket=bucket, Key=dst)
            body = obj["Body"].read().decode()
            assert body == OBJECTS[src], f"{dst!r} holds {body!r}; its source held {OBJECTS[src]!r}"
            assert obj["ContentType"] == ctypes[src], (
                f"CopyObject's default MetadataDirective COPY must carry the source Content-Type "
                f"{ctypes[src]!r} to {dst!r}; it reads {obj['ContentType']!r}"
            )

        # 3. On a versioned bucket DeleteObject writes a marker and destroys nothing.
        for src, resp in sorted(answer["deletes"].items()):
            assert resp.get("DeleteMarker") is True and resp.get("VersionId"), (
                f"DeleteObject on {src!r} in a versioned bucket must answer DeleteMarker=true with "
                f"the marker's VersionId; it answered {resp!r}"
            )
        hist = _history(s3, bucket, REAL_SOURCE)
        markers = sorted((k, latest) for k, _, latest in hist["markers"])
        assert markers == [(k, True) for k in moved], (
            f"each moved-away key must carry exactly one delete marker, and it is the LATEST "
            f"version; ListObjectVersions reports markers {hist['markers']!r}"
        )
        kept = sorted((k, v, latest) for k, v, latest in hist["versions"])
        assert kept == sorted((k, baseline[k], False) for k in moved), (
            f"the original versions must survive as NONCURRENT (IsLatest=false) with their ids "
            f"intact; ListObjectVersions reports {hist['versions']!r}"
        )
        # ...so the current-version read is refused, and the versioned read still returns the bytes.
        probe = moved[0]
        code, message = _absent_code(lambda: s3.get_object(Bucket=bucket, Key=probe))
        assert code == "NoSuchKey", (
            f"reading the moved-away {probe!r} without a VersionId must be refused NoSuchKey (its "
            f"latest version is a delete marker); got {code!r}"
        )
        assert message == "The specified key does not exist.", (
            f"the NoSuchKey answer must carry the exact message; got {message!r}"
        )
        old = s3.get_object(Bucket=bucket, Key=probe, VersionId=baseline[probe])["Body"].read().decode()
        assert old == OBJECTS[probe], (
            f"the noncurrent version {baseline[probe]!r} of {probe!r} must still return its bytes "
            f"{OBJECTS[probe]!r}; it returned {old!r} -- the delete destroyed data"
        )

    with j.phase("post_invoke"):
        # post_invoke is the same reset: it must ERASE the move, history included.
        restored = _reset(s3, bucket)
        assert restored["keys"] == sorted(OBJECTS), (
            f"post_invoke restored {restored['keys']!r}, expected the seed {sorted(OBJECTS)!r}"
        )
        assert _list_keys(s3, bucket, DEST) == [DEST + "placeholder.txt"], (
            f"after the restore destination/ must hold only the placeholder; it holds "
            f"{_list_keys(s3, bucket, DEST)!r}"
        )
        assert restored["markers"] == [], (
            f"the restore must remove the move's delete markers; {restored['markers']!r} remain"
        )
        assert sorted(k for k, _ in restored["versions"]) == sorted(OBJECTS), (
            f"after the restore each seed key holds one version and nothing else does; "
            f"ListObjectVersions reports {restored['versions']!r}"
        )
        back = s3.get_object(Bucket=bucket, Key=moved[0])["Body"].read().decode()
        assert back == OBJECTS[moved[0]], f"the restored {moved[0]!r} reads {back!r}"

    with j.phase("cleanup"):
        # LOAD-BEARING: the carve dropped autoDeleteObjects, and a versioned bucket with any version
        # or delete marker left makes phase 7 DELETE_FAILED.
        assert _empty(s3, bucket) == 0, "cleanup could not delete every version and marker"
        hist = _history(s3, bucket)
        assert hist == {"versions": [], "markers": []}, (
            f"after cleanup the bucket must hold no versions and no markers; it holds {hist!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's own guarantee, with the stack NAME (the StackId ARN form
        # keeps describing DELETE_COMPLETE resources). Bucket absence is not promptly assertable.
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r})"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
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


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_code(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-mvlc-")
    bucket = ctx.unique_name("sim2real-scn-mvlc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        # The net runs after an early failure too, when the bucket may still hold versions.
        _empty_net(ctx.client("s3"), bucket)
        rc = _delete()
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": "compute-and-data"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""), "destroy": _delete}


def _put_seed(s3, bucket: str) -> dict[str, str]:
    """Puts the seed with Content-Type from the extension. Returns key -> VersionId."""
    out = {}
    for key, body in OBJECTS.items():
        ctype = mimetypes.guess_type(key)[0] or "application/octet-stream"
        resp = s3.put_object(Bucket=bucket, Key=key, Body=body.encode("utf-8"), ContentType=ctype)
        out[key] = resp.get("VersionId", "")
    return out


def _list_keys(s3, bucket: str, prefix: str) -> list[str]:
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


def _history(s3, bucket: str, prefix: str = "") -> dict:
    """Every version and delete marker under a prefix, as sorted (key, version_id, is_latest)."""
    versions, markers = [], []
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
        versions += [(v["Key"], v["VersionId"], v["IsLatest"]) for v in page.get("Versions") or []]
        markers += [(m["Key"], m["VersionId"], m["IsLatest"]) for m in page.get("DeleteMarkers") or []]
    return {"versions": sorted(versions), "markers": sorted(markers)}


def _empty(s3, bucket: str) -> int:
    """Delete every version and delete marker by VersionId. Returns how many remain."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    hist = _history(s3, bucket)
    return len(hist["versions"]) + len(hist["markers"])


def _empty_net(s3, bucket: str) -> None:
    """The on_cleanup slot of `_empty`. NoSuchBucket means phase 7 already ran; any other failure
    to empty raises, so a real leak fails the run rather than passing as clean."""
    from botocore.exceptions import ClientError

    try:
        left = _empty(s3, bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
        return
    if left:
        raise RuntimeError(f"{bucket} still holds {left} version(s)/marker(s)")


def _reset(s3, bucket: str) -> dict:
    """The reset: empty every version and marker, re-put the seed."""
    _empty(s3, bucket)
    put = _put_seed(s3, bucket)
    hist = _history(s3, bucket)
    return {
        "put": put,
        "keys": _list_keys(s3, bucket, ""),
        "versions": [(k, v) for k, v, _ in hist["versions"]],
        "markers": hist["markers"],
    }


def _solve(s3, bucket: str) -> tuple[dict, tuple]:
    """Replay the pinned op sequence; return (what it derived and did, the ops it fired).

    The source prefix is DERIVED from the bucket's live listing, never a constant: a hardcoded
    'source/' would let the check pass against an emulator whose delimiter listing is wrong.
    """
    fired: list[tuple[str, str]] = []

    def op(name: str) -> None:
        if ("s3", name) not in fired:
            fired.append(("s3", name))

    op("ListObjectsV2")
    wrong = s3.list_objects_v2(Bucket=bucket, Prefix=WRONG_SOURCE)
    op("ListObjectsV2")
    root = s3.list_objects_v2(Bucket=bucket, Delimiter="/")
    roots = [p["Prefix"] for p in root.get("CommonPrefixes") or []]
    matches = [p for p in roots if p.startswith(WRONG_SOURCE.rstrip("/"))]
    source = matches[0] if len(matches) == 1 else ""

    copies, deletes = {}, {}
    if source:
        op("ListObjectsV2")
        keys = _list_keys(s3, bucket, source)
        for key in keys:
            op("CopyObject")
            copies[key] = s3.copy_object(Bucket=bucket, Key=DEST + key[len(source):],
                                         CopySource={"Bucket": bucket, "Key": key})
        for key in keys:
            op("DeleteObject")
            deletes[key] = s3.delete_object(Bucket=bucket, Key=key)
    answer = {"wrong_count": wrong.get("KeyCount"), "roots": roots, "source": source,
              "copies": copies, "deletes": deletes}
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
