"""e2e-list-s3-bucket-subdirectories-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-list-s3-bucket-subdirectories-lifecycle"

#: Both `e2e` and `lifecycle` -- that pair is how the check lint tells this shape from the shipped checks
#: whose GROUP is plain `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is INFRASTRUCTURE of the replay, not the subject.
SERVICES = ["s3"]

#: Execution order as a literal a gate can ast.literal_eval, entered through `with`
#: blocks -- deliberately NOT a dispatch table.
#:
#: FIVE phases. The task has neither a `pre_invoke` nor a `post_invoke` hook;
#: it is read-only introspection, so
#: there is no mutation to reset or restore and declaring either phase would fake one. `setup`
#: DOES exist: the template cannot seed the bucket's one object, so this phase uploads it.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-subdir-bucket" / "template.json"

#: The stack poll budget, in seconds. Declared as an explicit >300 s deadline because that is the
#: only lever that lifts the suite wrapper past the 300 s default: a CFN create plus a delete plus
#: five graded phases does not fit 300 s reliably on a slow control plane.
_STACK_DEADLINE_S = 600

#: The stack's mixed public-access block, as the template declares it.
_ESTATE_PAB = {"BlockPublicAcls": False, "IgnorePublicAcls": True,
               "BlockPublicPolicy": True, "RestrictPublicBuckets": True}


# ===== inlined estate: seed =====
# What the carved-away BucketDeployment would have uploaded, copied VERBATIM: `Hello world!!.`
# under the one subdirectory the stack exports. The solve phase derives the subdirectory from the
# key and the setup phase compares the bytes, so a re-typed copy would silently weaken both.
_SEED_KEY = "documents/sample.txt"
_SEED_BODY = b"Hello world!!."


# ===== inlined estate: trajectory =====
# The solve sequence for listing a bucket's subdirectories.
#
# Synthesised once and verified against real AWS. Held as SDK operations rather than CLI argv, so
# it does not pin a toolchain. ONE op: a Delimiter='/' ListObjectsV2 over the bucket root,
# paginated -- each page is the same op, recorded once, so a bucket with more subdirectories than
# one page does not move the sequence. The subdirectory set stays a DERIVATION over the bytes the
# listing returns; it is never frozen.
_TRAJ_OPS = (
    ("s3", "ListObjectsV2[Delimiter=/]"),
)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:deploy", "concern:e2e",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A CloudFormation-deployed versioned, encrypted bucket enforces that on real writes, a frozen
    listing trajectory still derives the subdirectory the stack exports, and emptying every version
    is what lets the stack's plain-Delete policy release the bucket on destroy.
    """
    # Token every GLOBALLY-SCOPED name: the bucket name. The seeded key lives INSIDE the
    # unique bucket, so it stays verbatim -- the derivation under test reads it.
    bucket_name = ctx.unique_name("sim2real-scn-subdir-e2e-")
    s3 = ctx.client("s3")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, bucket_name)
        assert est["bucket"] == bucket_name, (
            f"the stack's BucketName output is {est['bucket']!r}, expected {bucket_name!r}"
        )
        versioning = s3.get_bucket_versioning(Bucket=est["bucket"]).get("Status")
        assert versioning == "Enabled", f"the deployed bucket reports versioning {versioning!r}"
        rules = s3.get_bucket_encryption(
            Bucket=est["bucket"])["ServerSideEncryptionConfiguration"]["Rules"]
        algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
        assert algos == ["AES256"], f"the deployed bucket's default encryption is {algos!r}"
        pab = s3.get_public_access_block(Bucket=est["bucket"])["PublicAccessBlockConfiguration"]
        assert pab == _ESTATE_PAB, f"the deployed public-access block is {pab!r}, expected {_ESTATE_PAB!r}"
        empty = s3.list_objects_v2(Bucket=est["bucket"])
        assert empty["KeyCount"] == 0, (
            f"the freshly deployed bucket already lists {empty['KeyCount']!r} keys; the template "
            f"seeds nothing, the setup phase does"
        )

    with j.phase("setup"):
        # What the carved-away BucketDeployment would have uploaded.
        ctx.on_cleanup(lambda: _empty_net(ctx, est["bucket"]))  # net for phase 4
        put = s3.put_object(Bucket=est["bucket"], Key=_SEED_KEY, Body=_SEED_BODY)
        assert put.get("ServerSideEncryption") == "AES256", (
            f"the seeded object was stored with {put.get('ServerSideEncryption')!r}; the deployed "
            f"default encryption must apply"
        )
        keys = _keys(s3.list_objects_v2(Bucket=est["bucket"]))
        assert keys == [_SEED_KEY], f"after setup the bucket lists {keys!r}, expected [{_SEED_KEY!r}]"
        body = s3.get_object(Bucket=est["bucket"], Key=_SEED_KEY)["Body"].read()
        assert body == _SEED_BODY, f"the seeded object holds {body!r}, expected {_SEED_BODY!r}"

    with j.phase("solve"):
        subdirs, fired = _solve(ctx, est["bucket"])
        # The op sequence is GRADED, not decorative.
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        # The derivation, recomputed in Python from the keys the setup phase wrote.
        expected = sorted({k.split("/", 1)[0] + "/" for k in keys if "/" in k})
        assert subdirs == expected, (
            f"the trajectory derived subdirectories {subdirs!r}, the seeded keys imply {expected!r}"
        )
        assert subdirs == [est["subdir"]], (
            f"the trajectory derived {subdirs!r}; the stack exports exactly one subdirectory "
            f"{est['subdir']!r} -- the answer the task grades"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: the bucket is versioned and the template's DeletionPolicy is a plain Delete,
        # so phase 5 DELETE_FAILs unless every version and delete marker is gone. This replaces
        # the carved-away autoDeleteObjects custom resource.
        assert _empty(ctx, est["bucket"]) == 0, "cleanup left object versions in the bucket"
        chain = s3.list_object_versions(Bucket=est["bucket"])
        left = (chain.get("Versions") or []) + (chain.get("DeleteMarkers") or [])
        assert left == [], f"the bucket still holds {[(v['Key'], v['VersionId']) for v in left]!r}"

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, by stack NAME, never through the
        # data service: a deleted bucket can keep answering HeadBucket for minutes.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the ValidationError for the deleted stack {est['stack']!r} carried message "
            f"{message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained plumbing =====


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check.

    The name rides in the exception MESSAGE, not a wrapper frame. An AssertionError stays an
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
                f"[phase {i}/{len(self.phases)} {name}] {type(exc).__name__}: {exc}"
            ) from exc
        self._note(name, i, t0, "PASS")

    def _note(self, name: str, i: int, t0: float, verdict: str) -> None:
        self.log.append((name, i, round((time.monotonic() - t0) * 1000, 1), verdict))

    def dump(self) -> None:
        """Printed from on_cleanup, so it survives a timeout -- the one path with no attribution."""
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
    """The (code, message) fn() raises; a success fails the check -- for asserting an ABSENCE."""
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


def _deploy_estate(ctx, bucket_name: str) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-subdir-stk-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net below stays a real destroy for S6."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body; a failed delete raises so the runner records it."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE during cleanup")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BucketName", "ParameterValue": bucket_name}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "bucket": outs.get("BucketName", ""),
            "subdir": outs.get("SubDirectoryName", ""), "destroy": _delete}


def _keys(resp: dict) -> list[str]:
    return [o["Key"] for o in resp.get("Contents") or []]


def _empty(ctx, bucket: str) -> int:
    """Delete every version and delete marker; returns how many remain. Safe on an absent bucket."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                resp = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
                assert not resp.get("Errors"), f"DeleteObjects reported {resp.get('Errors')!r}"
        chain = s3.list_object_versions(Bucket=bucket)
        return len(chain.get("Versions") or []) + len(chain.get("DeleteMarkers") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0  # phase 5 already removed the bucket; nothing has leaked
        raise


def _empty_net(ctx, bucket: str) -> None:
    """The on_cleanup slot for phase 4: same body; a failed empty raises so the runner records it."""
    left = _empty(ctx, bucket)
    if left:
        raise AssertionError(f"{bucket} still holds {left} version(s) after the cleanup net")


def _solve(ctx, bucket: str) -> tuple[list[str], tuple]:
    """Replay the op sequence and return (the subdirectories it derived, the ops it fired).

    Returned rather than asserted here so every comparison is a GRADED assertion in run(). The
    derivation stays live: the prefixes are read out of the pages fetched at run time.
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        """Record each op the FIRST time it is issued, so pagination does not move the sequence."""
        if (service, name) not in fired:
            fired.append((service, name))

    subdirs: list[str] = []
    kwargs = {"Bucket": bucket, "Delimiter": "/"}
    while True:
        op("s3", "ListObjectsV2[Delimiter=/]")
        page = s3.list_objects_v2(**kwargs)
        subdirs.extend(p["Prefix"] for p in page.get("CommonPrefixes") or [])
        if not page.get("IsTruncated"):
            break
        kwargs["ContinuationToken"] = page["NextContinuationToken"]
    return subdirs, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
