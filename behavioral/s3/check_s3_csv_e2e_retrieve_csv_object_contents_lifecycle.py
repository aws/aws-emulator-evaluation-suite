"""s3-csv-e2e-retrieve-csv-object-contents-lifecycle."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-csv-e2e-retrieve-csv-object-contents-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint), with the leading `deploy` token that makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is the replay's deploy/destroy front-end.
SERVICES = ["s3"]

#: FIVE phases; each omission is a measurement:
#:
#:   pre_invoke  - not applicable: the task ships no pre_invoke/ hook (read-only introspection).
#:   post_invoke - not applicable: the task ships no post_invoke/ hook; nothing to restore.
#:
#: `setup` IS declared although scan.json's scenario.setup_scripts is []: the stack this task's
#: estate is carved from (s3_jkdf342er) seeds its one object through a BucketDeployment, and that
#: construct's effect is what the setup phase replays.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-csv-object-estate" / "template.json"

#: The declared wait for stack create/delete.
_STACK_DEADLINE_S = 600.0


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """Each phase gates the next: the stack's hardening must land before setup seeds the object,
    the seed must round-trip byte-exact through GetObject before solve parses it, and every
    version must be purged before destroy can reach DELETE_COMPLETE."""
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        bucket, key = est["outputs"].get("BucketName", ""), est["outputs"].get("ObjectName", "")
        assert (bucket, key) == (est["bucket"], trajectory.KEY), (
            f"the stack must publish the bucket it was given and the object name; it published "
            f"{est['outputs']!r}"
        )
        s3 = ctx.client("s3")
        # GetBucketLocation answers a null LocationConstraint for us-east-1 specifically; this is
        # that API's own encoding, not a region pin.
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        assert loc == ctx.region, f"the bucket must live in the region {ctx.region!r}; got {loc!r}"
        ver = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
        default = rules[0]["ApplyServerSideEncryptionByDefault"]
        assert (ver, default.get("SSEAlgorithm"), "KMSMasterKeyID" in default) == (
            "Enabled", "aws:kms", False), (
            f"the stack must enable versioning and an aws:kms default naming no key; got {ver!r}, "
            f"{rules!r}"
        )
        stmts = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
        tls = [s for s in stmts if s.get("Condition") == {"Bool": {"aws:SecureTransport": "false"}}]
        assert len(tls) == 1 and tls[0]["Effect"] == "Deny" and tls[0]["Action"] == "s3:*", (
            f"the bucket policy must carry one deny-insecure-transport statement; got {stmts!r}"
        )

    with j.phase("setup"):
        # The carved-away BucketDeployment: one PutObject, Content-Type guessed from the .csv suffix.
        put = s3.put_object(Bucket=bucket, Key=key, Body=trajectory.SEED, ContentType="text/csv")
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents") or []]
        assert keys == [key], f"after seeding the bucket must list only {key!r}; got {keys!r}"
        head = s3.head_object(Bucket=bucket, Key=key)
        got = (head["ContentLength"], head.get("ServerSideEncryption"), head.get("VersionId"))
        assert got == (len(trajectory.SEED), "aws:kms", put.get("VersionId")) and put.get("VersionId"), (
            f"the seeded object must be {len(trajectory.SEED)} bytes, SSE-KMS by the bucket default and "
            f"versioned; got {got!r}"
        )

    with j.phase("solve"):
        answer, body, fired = _solve(ctx, bucket, key)
        # The frozen sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert body == trajectory.SEED, (
            f"GetObject must return exactly the bytes setup stored; got {body!r}"
        )
        rows = list(csv.reader(io.StringIO(body.decode("utf-8"))))
        assert rows == trajectory.EXPECTED_ROWS, (
            f"the object must parse to the header and three rows the task's answer names; got {rows!r}"
        )
        assert answer.endswith(body.decode("utf-8") + "\n") and key in answer and bucket in answer, (
            f"the composed answer must name the object and bucket and end with its contents; got "
            f"{answer!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket is versioned and holds the seeded object, and the carved template
        # has no autoDeleteObjects, so the delete fails BucketNotEmpty unless this empties it.
        removed = _empty_versions(s3, bucket)
        assert removed >= 1, f"the seeded object's version must be removed; removed {removed!r}"
        left = _version_count(s3, bucket)
        assert left == 0, f"the bucket must hold no version or delete marker before destroy; got {left!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME; bucket absence is not promptly
        # assertable through S3.
        code = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


class _Trajectory:
    #: Operations in first-issue order; `assert fired == trajectory.OPS` makes this a graded claim.
    OPS = (
        ("s3", "GetObject"),
    )

    #: The object name the stack exports.
    KEY = "sample.csv"

    #: The bytes the setup phase seeds the object with.
    SEED = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"

    #: The rows the seeded CSV parses to.
    EXPECTED_ROWS = [
        ["Name", "Age", "City"],
        ["John", "25", "New York"],
        ["Jane", "30", "London"],
        ["Bob", "35", "Paris"],
    ]


def _solve(ctx, bucket: str, key: str) -> tuple[str, bytes, tuple]:
    """Fetch the object and compose the answer; return (the answer, the body read, the ops fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []
    fired.append(("s3", "GetObject"))
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    answer = (f"Successfully retrieved the contents of the CSV object file {key} that is available "
              f"in S3 bucket {bucket}:\n\n{body.decode('utf-8')}\n")
    return answer, body, tuple(fired)


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The phase name rides in the exception MESSAGE, not in a wrapper frame: the runner keeps only the
    last few formatted traceback entries, so a frame is lost. An AssertionError stays an
    AssertionError (the runner grades those MISMATCH and everything else ERROR), and a
    non-assertion's original text is interpolated, because the "emulator never came up" signal is
    derived from the detail string.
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
        """Printed from on_cleanup, so it survives a timeout, the one path with no attribution."""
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


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check, for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-csv-e2e-")
    bucket = ctx.unique_name("sim2real-csv-e2e-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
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
        """The on_cleanup slot: empty the bucket, then the same destroy; a bucket already gone is
        clean, anything else must raise so a failed teardown fails the check."""
        from botocore.exceptions import ClientError

        s3 = ctx.client("s3")
        try:
            _empty_versions(s3, bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE; read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": bucket, "outputs": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _empty_versions(s3, bucket: str) -> int:
    """Delete every object version and delete marker; return how many were removed."""
    removed = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
            errors = resp.get("Errors") or []
            assert not errors, f"DeleteObjects on {bucket!r} reported per-key errors {errors!r}"
            removed += len(resp.get("Deleted") or [])
    return removed


def _version_count(s3, bucket: str) -> int:
    count = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        count += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return count


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
