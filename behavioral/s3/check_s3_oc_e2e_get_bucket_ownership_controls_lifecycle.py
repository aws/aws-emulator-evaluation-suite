"""s3-oc-e2e-get-bucket-ownership-controls-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-oc-e2e-get-bucket-ownership-controls-lifecycle"

#: Both `e2e` and `lifecycle` (the check lint), with the leading `deploy` token that makes the check lint require
#: the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is the replay's deploy/destroy front-end.
SERVICES = ["s3"]

#: FOUR phases; each omission is a measurement:
#:
#:   setup       - omitted. scan.json's scenario.setup_scripts is [] and the S3 stack this estate
#:                 is carved from has no BucketDeployment; its one seeded object comes from an
#:                 AwsCustomResource inside the stack, so it is replayed inside `deploy`.
#:   pre_invoke  - not applicable: the task ships no pre_invoke/ hook (read-only introspection).
#:   post_invoke - not applicable: the task ships no post_invoke/ hook; nothing to restore.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-ownership-controls" / "template.json"

#: The declared wait for stack create/delete.
_STACK_DEADLINE_S = 600.0

#: What the carved-away AwsCustomResource writes into the lifecycle-ruled bucket on create.
_SEED_KEY = "example.txt"
_SEED_BODY = b"Hello, World!"


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """CloudFormation's OwnershipControls and AccessControl:Private must land as the bucket's
    single rule and an owner-only ACL; GetBucketOwnershipControls must reproduce the stack's
    declared per-bucket answer, and emptying the versioned bucket is what lets delete proceed."""
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        buckets = [est["outputs"].get(k, "") for k in trajectory.BUCKET_OUTPUTS]
        assert buckets == [est["base"] + s for s in ("-one", "-two", "-three")], (
            f"the stack must publish the three bucket names it was given; it published "
            f"{est['outputs']!r}"
        )
        s3 = ctx.client("s3")
        third = buckets[2]
        # The carved-away AwsCustomResource: one object into the lifecycle-ruled bucket.
        s3.put_object(Bucket=third, Key=_SEED_KEY, Body=_SEED_BODY, ContentType="text/plain")
        got = s3.get_object(Bucket=third, Key=_SEED_KEY)["Body"].read()
        assert got == _SEED_BODY, f"the seeded object must read back {_SEED_BODY!r}; got {got!r}"
        # CloudFormation's `AccessControl: Private` beside ObjectWriter: ACLs enabled, owner-only.
        bucket_grants = _grants(s3.get_bucket_acl(Bucket=third))
        object_grants = _grants(s3.get_object_acl(Bucket=third, Key=_SEED_KEY))
        assert (bucket_grants, object_grants) == ([("owner", "FULL_CONTROL")],) * 2, (
            f"AccessControl Private under ObjectWriter must leave the bucket and its object "
            f"owner-only; bucket {bucket_grants!r}, object {object_grants!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, buckets)
        # The frozen sequence is graded, not decorative.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert len(answer) == 3, f"the walk must read all three buckets; it read {answer!r}"
        declared = {
            buckets[0]: est["outputs"].get("ACLStatus1"),
            buckets[1]: est["outputs"].get("ACLStatus1"),
            buckets[2]: est["outputs"].get("ACLStatus3"),
        }
        assert declared == {buckets[0]: "BucketOwnerEnforced", buckets[1]: "BucketOwnerEnforced",
                            buckets[2]: "ObjectWriter"}, (
            f"the stack's ACLStatus outputs must declare the expected answer; got {declared!r}"
        )
        assert answer == declared, (
            f"GetBucketOwnershipControls must reproduce what the stack declared, bucket by bucket: "
            f"declared {declared!r}, derived {answer!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the third bucket is versioned and holds the seeded object, and the carved
        # template has no autoDeleteObjects, so the delete fails BucketNotEmpty unless this empties it.
        removed = _empty_versions(s3, third)
        assert removed >= 1, f"the seeded object's version must be removed; removed {removed!r}"
        left = {b: _version_count(s3, b) for b in buckets}
        assert left == {b: 0 for b in buckets}, (
            f"every bucket must hold no version or delete marker before destroy; got {left!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # CloudFormation's own guarantee, by stack NAME; bucket absence is not promptly
        # assertable through S3.
        got = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r} "
            f"with the exact not-found message; got {got!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers =====
# The fixed solve sequence, verified against real AWS and pinned as SDK operations. The ANSWER
# (which value each bucket carries) is read at run time, never pinned.
class _Trajectory:
    #: Operations in first-issue order; `assert fired == trajectory.OPS` makes this a graded claim.
    OPS = (
        ("s3", "GetBucketOwnershipControls"),
    )

    #: The stack outputs naming the three buckets, in the order the task asks about them.
    BUCKET_OUTPUTS = ("EmptyS3Bucket1", "EmptyS3Bucket2", "S3BucketWithLifeCycleRules")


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


def _absent_code(fn) -> tuple:
    """The (code, message) fn() raises; a success fails the check, for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the carved template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2eoc-")
    base = ctx.unique_name("sim2real-scn-e2eoc-b-")
    state = {"deleted": None}
    names = {"EnforcedBucketName": base + "-one", "VersionedBucketName": base + "-two",
             "LifecycleBucketName": base + "-three"}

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
        """The on_cleanup slot: empty the buckets, then the same destroy; a failed delete raises."""
        from botocore.exceptions import ClientError

        s3 = ctx.client("s3")
        for bucket in names.values():
            try:
                _empty_versions(s3, bucket)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchBucket":
                    raise
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE during cleanup"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in names.items()],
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
    return {"stack": stack, "base": base, "outputs": outs, "destroy": _delete}


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _grants(acl: dict) -> list:
    """An ACL's grants as sorted (grantee, permission) pairs; the bucket owner reads as "owner"."""
    owner = acl["Owner"]["ID"]
    out = []
    for g in acl.get("Grants") or []:
        grantee = g["Grantee"]
        if grantee.get("Type") == "CanonicalUser":
            who = "owner" if grantee.get("ID") == owner else "other:" + str(grantee.get("ID"))
        else:
            who = "group:" + str(grantee.get("URI", "")).rsplit("/", 1)[-1]
        out.append((who, g["Permission"]))
    return sorted(out)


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


def _solve(ctx, buckets: list) -> tuple[dict, tuple]:
    """Replay the fixed GetBucketOwnershipControls sequence; return (bucket -> ObjectOwnership,
    the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []
    answer: dict[str, str] = {}
    for bucket in buckets:
        if ("s3", "GetBucketOwnershipControls") not in fired:
            fired.append(("s3", "GetBucketOwnershipControls"))
        rules = s3.get_bucket_ownership_controls(Bucket=bucket)["OwnershipControls"]["Rules"]
        # The query reads Rules[0]; a second rule would make that answer ambiguous.
        assert len(rules) == 1, f"{bucket!r} must carry exactly one ownership rule; got {rules!r}"
        answer[bucket] = rules[0]["ObjectOwnership"]
    return answer, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
