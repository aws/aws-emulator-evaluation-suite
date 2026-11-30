"""s3-csvcols-e2e-download-identify-columns-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-csvcols-e2e-download-identify-columns-lifecycle"

#: Both `e2e` and `lifecycle` — the check lint's discriminator. The leading `deploy` token makes the check lint
#: require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3"]

#: FIVE phases: deploy the hardened bucket, seed it (setup), derive the answer
#: (solve), purge every version (cleanup), then tear the stack down (destroy).
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-csvcols-hardened-bucket" / "template.json"

#: The declared wait, which lifts the suite's per-check budget past the 300 s light ceiling.
_STACK_DEADLINE_S = 600.0


class _Trajectory:
    """The frozen one-call sequence that answers the question: a single GetObject.

    The DERIVATION stays live: which columns are unique is computed at run time from the bytes
    GetObject returns, because a frozen answer would pass against an emulator that served the wrong
    content.
    """

    #: Graded with `assert fired == trajectory.OPS`: this sequence was SUFFICIENT.
    OPS = (("s3", "GetObject"),)

    #: The key the stack exports as its FileName output.
    KEY = "products.csv"


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Deploy a versioned, SSE-S3, TLS-enforcing bucket via CloudFormation, confirm each property
    surfaced through S3's own API, then download a seeded CSV byte-for-byte to derive its unique and
    duplicate columns; destroy only reaches DELETE_COMPLETE once every object version is purged.
    """
    import hashlib
    import json

    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        bucket = est["bucket"]
        assert bucket == est["requested"], (
            f"the stack must publish the bucket it was asked to name; requested {est['requested']!r}, "
            f"output {bucket!r}"
        )
        assert est["file_name"] == trajectory.KEY, (
            f"the stack's FileName output must name {trajectory.KEY!r}; got {est['file_name']!r}"
        )
        s3 = ctx.client("s3")
        ver = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        assert ver == "Enabled", f"VersioningConfiguration must surface as Enabled; got {ver!r}"
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
        assert algos == ["AES256"], f"BucketEncryption must surface as one AES256 rule; got {rules!r}"
        bpa = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        assert all(bpa.get(k) is True for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")), (
            f"PublicAccessBlockConfiguration must surface with all four flags True; got {bpa!r}"
        )
        stmt = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
        assert len(stmt) == 1 and stmt[0].get("Condition") == {
            "Bool": {"aws:SecureTransport": "false"}}, (
            f"the BucketPolicy must surface as one deny-non-TLS statement; got {stmt!r}"
        )
        assert sorted(stmt[0].get("Resource") or []) == sorted(
            [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]), (
            f"Fn::GetAtt Arn and its Fn::Join '/*' must resolve to the bucket's two ARNs; got "
            f"{stmt[0].get('Resource')!r}"
        )

    with j.phase("setup"):
        # ContentType matches what `aws s3 sync` guesses for a .csv upload.
        put = s3.put_object(Bucket=bucket, Key=trajectory.KEY, Body=_SEED_BYTES, ContentType="text/csv")
        listed = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or [])
        assert listed == [trajectory.KEY], f"setup must leave exactly {trajectory.KEY!r}; listing found {listed!r}"
        head = s3.head_object(Bucket=bucket, Key=trajectory.KEY)
        assert head["ETag"] == f'"{hashlib.md5(_SEED_BYTES).hexdigest()}"', (
            f"the seeded object's ETag must be the MD5 of the seed; got {head['ETag']!r}"
        )
        assert head.get("ServerSideEncryption") == "AES256", (
            f"the template's default encryption must apply to the seeded object; got "
            f"{head.get('ServerSideEncryption')!r}"
        )
        assert head.get("VersionId") == put.get("VersionId") and put.get("VersionId"), (
            f"the versioned bucket must mint a VersionId on the seed; put {put!r}, head {head!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(s3, bucket, trajectory.KEY)
        # The frozen sequence is GRADED.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert answer["bytes"] == len(_SEED_BYTES), (
            f"the download must be the {len(_SEED_BYTES)} seeded bytes; got {answer['bytes']!r}"
        )
        assert answer["header"] == _HEADER, f"six columns {_HEADER!r}; derived {answer['header']!r}"
        assert answer["unique"] == _UNIQUE, f"unique columns {_UNIQUE!r}; derived {answer['unique']!r}"
        assert answer["duplicate"] == _DUPLICATE, (
            f"only category repeats (Electronics); derived {answer['duplicate']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket is DeletionPolicy:Delete and versioned, so destroy DELETE_FAILs
        # unless this phase purges every version first.
        remaining = _purge_versions(s3, bucket)
        assert remaining == 0, f"cleanup must purge every version and delete marker; {remaining!r} remain"
        page = s3.list_object_versions(Bucket=bucket)
        left = (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])
        assert left == [], f"after cleanup the bucket must list no versions at all; got {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's OWN guarantee, by stack NAME, never bucket absence.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


def _solve(s3, bucket: str, key: str) -> tuple[dict, tuple]:
    """Replay the fixed one-call sequence and return (the derived answer, the ops it fired)."""
    fired: list[tuple[str, str]] = []
    fired.append(("s3", "GetObject"))
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    got = _derive(body)
    got["bytes"] = len(body)
    return got, tuple(fired)


def _purge_versions(s3, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    page = s3.list_object_versions(Bucket=bucket)
    return len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
    AssertionError and a non-assertion's original text is interpolated.
    """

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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}") from exc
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


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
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
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-csvcols-e2e-")
    bucket = ctx.unique_name("sim2real-scn-csvcols-e2e-b-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: raises if the stack did not reach DELETE_COMPLETE (RF-H3)."""
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    def _empty_net() -> None:
        """Purge the bucket before the stack delete runs; LIFO pops this FIRST."""
        _purge_versions(ctx.client("s3"), bucket)

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)   # pops first
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "CsvBucketName", "ParameterValue": bucket},
                    {"ParameterKey": "FileName", "ParameterValue": _Trajectory.KEY}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "requested": bucket, "bucket": outs.get("CsvBucketName", ""),
            "file_name": outs.get("FileName", ""), "destroy": _delete}


# ===== seeded fixture bytes and the CSV derivation =====
#: The seeded CSV, byte-for-byte — including the eight leading spaces each data row carries and the
#: absence of a trailing newline. `_derive` strips each cell before comparing, so the bytes matter
#: here, not just the semantic content: an emulator that normalises whitespace or appends a newline
#: changes what is downloaded even though the derived answer would still look right.
_SEED = (
    "product_id,name,category,price,stock,description\n"
    "        PROD001,Gaming Laptop,Electronics,1299.99,10,High-performance gaming laptop\n"
    "        PROD002,Wireless Mouse,Electronics,29.99,50,Ergonomic wireless mouse\n"
    "        PROD003,Coffee Maker,Appliances,79.99,25,Programmable coffee maker\n"
    "        PROD004,Running Shoes,Sports,89.99,30,Professional running shoes\n"
    "        PROD005,Backpack,Accessories,49.99,40,Water-resistant backpack"
)
_SEED_BYTES = _SEED.encode()

#: The expected facts, derived by hand from the seed above: six columns, five of them unique per
#: row, one (category) repeating "Electronics".
_HEADER = ["product_id", "name", "category", "price", "stock", "description"]
_UNIQUE = ["product_id", "name", "price", "stock", "description"]
_DUPLICATE = {"category": "Electronics"}


def _derive(body: bytes) -> dict:
    """Unique vs duplicate columns of a CSV body.

    Every cell is stripped, blank rows dropped, the first row is the header; a column is unique iff
    its values form a set of the same size. Returned rather than asserted so every comparison is a
    graded assertion in run().
    """
    import collections
    import csv
    import io

    rows = [[c.strip() for c in r] for r in csv.reader(io.StringIO(body.decode()))
            if any(c.strip() for c in r)]
    header, data = rows[0], rows[1:]
    unique, dup = [], {}
    for i, col in enumerate(header):
        values = [r[i] for r in data]
        if len(set(values)) == len(values):
            unique.append(col)
        else:
            counts = collections.Counter(values)
            dup[col] = next(v for v, c in counts.items() if c > 1)
    return {"header": header, "rows": len(data), "unique": unique, "duplicate": dup}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
