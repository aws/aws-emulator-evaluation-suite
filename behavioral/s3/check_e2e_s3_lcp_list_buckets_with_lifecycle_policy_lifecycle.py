"""e2e-s3-lcp-list-buckets-with-lifecycle-policy-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-s3-lcp-list-buckets-with-lifecycle-policy-lifecycle"

#: Both `e2e` and `lifecycle` -- that pair is how the check lint tells this shape from the shipped checks
#: whose GROUP is plain `lifecycle`. The leading `deploy` token is what makes the check lint require the
#: deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only. CloudFormation is exercised hard, but as INFRASTRUCTURE of the
#: replay (its deploy/destroy front-end), not as what is under test.
SERVICES = ["s3"]

#: Execution order as a literal a gate can ast.literal_eval, entered through `with`
#: blocks -- deliberately NOT a dispatch table, whose ast.Subscript callee makes the check lint stop firing.
#:
#: FIVE phases. There is no pre/post hook to reproduce: this check is read-only introspection with
#: no mutation to reset or restore, so declaring either would be a faked phase. `setup` DOES exist:
#: the stack this estate is carved from seeds the lifecycle bucket with `example.txt` through a
#: Lambda-backed custom resource (not carvable), so that write is reproduced directly here.
#: `cleanup` is LOAD-BEARING: the carved buckets are plain DeletionPolicy Delete with no
#: autoDeleteObjects handler, so the versioned lifecycle bucket must be emptied of every version or
#: phase 5 DELETE_FAILs.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-lcp-lifecycle-estate" / "template.json"

#: The stack poll budget, in seconds -- the explicit >300 s deadline that lifts the suite wrapper
#: past the 300 s default. A CFN create plus a delete plus five graded phases does not fit 300 s
#: reliably.
_STACK_DEADLINE_S = 600


# ===== inlined estate: seed =====
# What the carved-away `AwsCustomResource CreateFile` would have written, copied verbatim from its
# putObject parameters in the source CDK stack.
_SEED_KEY = "example.txt"
_SEED_BODY = b"Hello, World!"
_SEED_CONTENT_TYPE = "text/plain"

#: The lifecycle bucket's six rules as the carved template declares them, by the ACTION each carries
#: and the scope it applies to -- the comparison below derives both from the deployed configuration,
#: so CloudFormation's spelling of the scope (legacy Prefix or Filter) is graded, not assumed.
_DECLARED = (
    (("Transitions",), "", (("STANDARD_IA", 30),)),
    (("Transitions",), "", (("GLACIER", 90),)),
    (("Expiration",), "", 365),
    (("Expiration",), "logs/", 30),
    (("AbortIncompleteMultipartUpload",), "", 7),
    (("Expiration", "NoncurrentVersionExpiration"), "temp/", 7),
)


# ===== inlined estate: trajectory =====
# The solve sequence this check replays: a client that lists every bucket and filters client-side
# would admit other runs' buckets in a shared sandbox account, so the ONE deliberate deviation is a
# server-side ListBuckets Prefix naming this run's minted base. The name filter and the per-bucket
# GetBucketLifecycleConfiguration probe derive the ANSWER at run time from what those calls return --
# never frozen.
#
# Each entry is (service, operation with the argument that distinguishes it), recorded the first
# time it is issued, so pagination and the number of candidates do not change the sequence.
_TRAJ_OPS = (
    ("s3", "ListBuckets[Prefix]"),
    ("s3", "GetBucketLifecycleConfiguration"),
)


def _excluded(name: str) -> bool:
    """The name filter: CDK asset, CloudTrail, deployments and do-not-delete buckets."""
    return ("cdk-" in name or "cloudtrail" in name
            or name.startswith("deployments") or name.startswith("do-not-delete-"))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:deploy", "concern:e2e", "dp:api", "plane:data")
def run(ctx) -> None:
    """Deploys four buckets -- one with a six-rule lifecycle policy, one a decoy with an excluded name
    -- then derives the lifecycle bucket via a frozen ListBuckets/GetBucketLifecycleConfiguration
    trajectory, empties it and destroys the stack.
    """
    # Token every GLOBALLY-SCOPED name: bucket names are global, and the stack names
    # all three. They share one minted base so the solve phase can narrow ListBuckets to this run.
    base = ctx.unique_name("sim2real-lcp-e2e-")
    names = {"plain": f"{base}-bucket1", "monitored": f"{base}-bucket2",
             "lifecycle": f"{base}-bucket3", "trail": f"{base}-cloudtrail"}

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout
    s3 = ctx.client("s3")

    with j.phase("deploy"):
        est = _deploy_estate(ctx, names)
        assert est["outputs"] == {
            "EmptyS3Bucket1": names["plain"], "S3BucketWithAlarm": names["monitored"],
            "S3BucketWithLifeCycleRules": names["lifecycle"], "TrailClassBucket": names["trail"],
        }, f"the stack's outputs are {est['outputs']!r}, expected the four minted names"
        read = _settled(lambda: _lifecycle(s3, names["lifecycle"]),
                        lambda r: _is_config(r) and len(r["Rules"]) == len(_DECLARED),
                        description="the deployed six-rule lifecycle configuration")
        got = tuple(_shape(rule) for rule in read["Rules"])
        assert got == _DECLARED, (
            f"the deployed lifecycle rules read as {got!r}, the template declares {_DECLARED!r}"
        )
        noncurrent = next(r for r in read["Rules"] if "NoncurrentVersionExpiration" in r)
        noncurrent_days = noncurrent["NoncurrentVersionExpiration"].get("NoncurrentDays")
        assert noncurrent_days == 1, (
            f"the temp/ rule's NoncurrentVersionExpiration is "
            f"{noncurrent['NoncurrentVersionExpiration']!r}, expected NoncurrentDays=1"
        )
        assert all(rule["Status"] == "Enabled" for rule in read["Rules"]), (
            f"a deployed rule is not Enabled: {[r['Status'] for r in read['Rules']]!r}"
        )
        for role in ("plain", "monitored"):
            state = _settled(lambda n=names[role]: _lifecycle(s3, n),
                             lambda r: r == "NoSuchLifecycleConfiguration",
                             description=f"the {role} bucket answering NoSuchLifecycleConfiguration")
            assert state == "NoSuchLifecycleConfiguration", f"{role}: {state!r}"
        trail = _settled(lambda: _lifecycle(s3, names["trail"]),
                         lambda r: _rule_ids(r) == ["trail-retention"],
                         description="the decoy's lifecycle configuration")
        assert _rule_ids(trail) == ["trail-retention"], f"decoy rules {trail!r}"
        versioning = s3.get_bucket_versioning(Bucket=names["lifecycle"]).get("Status")
        assert versioning == "Enabled", f"the lifecycle bucket's versioning is {versioning!r}"

    with j.phase("setup"):
        # What the carved-away CreateFile custom resource would have written.
        put = s3.put_object(Bucket=names["lifecycle"], Key=_SEED_KEY, Body=_SEED_BODY,
                            ContentType=_SEED_CONTENT_TYPE)
        assert put.get("VersionId"), f"a versioned bucket's PutObject returned no VersionId: {put!r}"
        got = s3.get_object(Bucket=names["lifecycle"], Key=_SEED_KEY)
        body = got["Body"].read()
        assert body == _SEED_BODY, f"the seeded object reads back {body!r}, expected {_SEED_BODY!r}"
        assert got["ContentType"] == _SEED_CONTENT_TYPE, f"ContentType is {got['ContentType']!r}"
        versions = _versions(ctx, names["lifecycle"])
        assert versions == [(_SEED_KEY, put["VersionId"])], (
            f"the lifecycle bucket holds versions {versions!r}, expected exactly the seed"
        )

    with j.phase("solve"):
        answer, candidates, fired = _solve(ctx, base)
        # The solve sequence is GRADED, not decorative.
        assert fired == _TRAJ_OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_TRAJ_OPS!r}"
        )
        assert sorted(candidates) == sorted(names.values()), (
            f"ListBuckets(Prefix) enumerated {sorted(candidates)!r}, expected the four stack buckets"
        )
        assert answer == [names["lifecycle"]], (
            f"the trajectory derived {answer!r}; the one non-excluded bucket with a lifecycle policy "
            f"is {names['lifecycle']!r} (the decoy {names['trail']!r} has one but is excluded)"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING: no autoDeleteObjects handler survived the carve, and a bucket that still
        # holds a version makes the stack delete fail.
        ctx.on_cleanup(lambda: _empty_net(ctx, names["lifecycle"]))
        assert _empty(ctx, names["lifecycle"]) == 0, "cleanup left versions in the lifecycle bucket"
        assert _versions(ctx, names["lifecycle"]) == [], (
            f"the lifecycle bucket still holds {_versions(ctx, names['lifecycle'])!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee, by stack NAME -- never bucket
        # absence, which S3 does not bound.
        code = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert code == "ValidationError", (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {code!r}) -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== helpers (self-contained) =====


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


def _settled(probe, predicate, *, description: str, timeout_s: float = 120.0,
             interval_s: float = 1.0, streak: int = 5):
    """Poll until `streak` CONSECUTIVE reads satisfy predicate; return the last read.

    A bucket's lifecycle configuration is eventually consistent and not monotonic: measured on real
    AWS, reads in the seconds after a write alternate between the new value and an older one.
    """
    deadline = time.monotonic() + timeout_s
    run, last = 0, None
    while time.monotonic() < deadline:
        last = probe()
        run = run + 1 if predicate(last) else 0
        if run >= streak:
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not settled within {timeout_s}s. Last read: {last!r}")


def _absent_code(fn) -> str:
    """The error code fn() raises; a success fails the check -- for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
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


def _deploy_estate(ctx, names: dict) -> dict:
    """Apply the carved template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-lcp-e2e-stk-")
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
        """The on_cleanup slot: empty every bucket (a failed run may stop before phase 4), then delete."""
        for name in names.values():
            _empty_net(ctx, name)
        rc = _delete()
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "PlainBucketName", "ParameterValue": names["plain"]},
            {"ParameterKey": "MonitoredBucketName", "ParameterValue": names["monitored"]},
            {"ParameterKey": "LifecycleBucketName", "ParameterValue": names["lifecycle"]},
            {"ParameterKey": "TrailBucketName", "ParameterValue": names["trail"]},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    # Poll for ANY terminal state, then assert on success.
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
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _lifecycle(s3, bucket: str):
    """The bucket's GetBucketLifecycleConfiguration body, or the error CODE it answered with."""
    from botocore.exceptions import ClientError

    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    resp.pop("ResponseMetadata", None)
    return resp


def _is_config(read) -> bool:
    return isinstance(read, dict) and "Rules" in read


def _rule_ids(read) -> list:
    return [r.get("ID") for r in read["Rules"]] if _is_config(read) else []


def _shape(rule: dict) -> tuple:
    """(actions present, scope prefix, the action's size) -- whichever spelling the scope came in."""
    actions = tuple(sorted(k for k in ("Transitions", "Expiration", "AbortIncompleteMultipartUpload",
                                       "NoncurrentVersionExpiration") if k in rule))
    scope = (rule.get("Filter") or {}).get("Prefix", rule.get("Prefix", ""))
    if "Transitions" in rule:
        size = tuple((t["StorageClass"], t["Days"]) for t in rule["Transitions"])
    elif "Expiration" in rule:
        size = rule["Expiration"].get("Days")
    else:
        size = rule["AbortIncompleteMultipartUpload"]["DaysAfterInitiation"]
    return actions, scope, size


def _versions(ctx, bucket: str) -> list:
    """Every (key, version) and delete marker in the bucket, paginated."""
    out = []
    for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
        out.extend((v["Key"], v["VersionId"])
                   for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []))
    return out


def _empty(ctx, bucket: str) -> int:
    """Delete every version and delete marker; return how many remain. NoSuchBucket counts as empty."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        held = _versions(ctx, bucket)
        if held:
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": k, "VersionId": v} for k, v in held]})
        return len(_versions(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0  # phase 5 already removed the bucket; nothing has leaked
        raise


def _empty_net(ctx, bucket: str) -> None:
    """The on_cleanup slot for emptying: same body, raises if a version survives it."""
    left = _empty(ctx, bucket)
    assert left == 0, f"{bucket} still holds {left} version(s) after the cleanup net"


def _solve(ctx, base: str) -> tuple[list, list, tuple]:
    """Replay the solve sequence; return (the derived answer, the candidates, the ops fired).

    Returned rather than asserted here so every comparison is a GRADED assertion in run(). The
    answer is derived from what the calls return, so a frozen value could never pass an emulator
    whose GetBucketLifecycleConfiguration answers wrongly.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    candidates: list[str] = []
    token = None
    while True:
        op("s3", "ListBuckets[Prefix]")
        extra = {"ContinuationToken": token} if token else {}
        page = s3.list_buckets(Prefix=base, **extra)
        candidates.extend(b["Name"] for b in page["Buckets"])
        token = page.get("ContinuationToken")
        if not token:
            break

    matches: list[str] = []
    for bucket in candidates:
        if _excluded(bucket):
            continue
        op("s3", "GetBucketLifecycleConfiguration")
        try:
            s3.get_bucket_lifecycle_configuration(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchLifecycleConfiguration":
                continue
            raise
        matches.append(bucket)
    return sorted(matches), candidates, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
