"""sseinv-e2e-report-unencrypted-s-buckets-lifecycle."""

from __future__ import annotations

import contextlib
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "sseinv-e2e-report-unencrypted-s-buckets-lifecycle"
GROUP = "deploy-e2e-lifecycle"
SERVICES = ["kms", "s3"]

#: `setup` reproduces a bucket-deployment construct's effect of seeding the KMS bucket with
#: sample.csv; the scenario is otherwise read-only, so there is no pre_invoke/post_invoke pair.
PHASES = ("deploy", "setup", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfn-sse-inventory" / "template.json"

_STACK_DEADLINE_S = 600  # each of create and delete, polled

#: What the bucket-deployment construct writes into the KMS bucket.
_SEED_KEY = "sample.csv"
_SEED_BODY = b"Name,Age,City\nJohn,25,New York\nJane,30,London\nBob,35,Paris"


class _Trajectory:
    """The scenario trajectory: list, then locate and read encryption per bucket, as SDK
    operation names. ListBuckets is narrowed to the stack's own name prefix, because the answer
    must be a function of this estate alone, not of whatever else shares the account.
    """

    #: Each op the first time it fires, in order. Graded: `assert fired == _Trajectory.OPS`.
    OPS = ("s3.ListBuckets", "s3.GetBucketLocation", "s3.GetBucketEncryption")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The four-bucket estate deploys under CloudFormation, the seed lands under the AWS-managed
    key, the fixed call sequence partitions SSE-KMS from SSE-S3 buckets by the rules S3 reports,
    and cleanup plus destroy release every bucket the stack took.
    """
    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        names = [est["prod"], est["staging"], est["plain_a"], est["plain_b"]]
        assert [n for n in names if not n] == [], (
            f"the stack must output all four bucket names, it output {est!r}"
        )
        foreign = [n for n in names if not n.startswith(est["prefix"])]
        assert foreign == [], f"names outside the check's own prefix: {foreign!r}"

    with j.phase("setup"):
        s3 = ctx.client("s3")
        put = s3.put_object(Bucket=est["prod"], Key=_SEED_KEY, Body=_SEED_BODY)
        assert _list_keys(ctx, est["prod"]) == [_SEED_KEY], "the seed is not listed"
        head = s3.head_object(Bucket=est["prod"], Key=_SEED_KEY)
        assert head.get("ServerSideEncryption") == "aws:kms", f"the seed reports {head!r}"
        assert head.get("VersionId") == put.get("VersionId") not in (None, "null"), (
            f"the versioned bucket must mint a real version id for the seed: {head!r}"
        )
        manager = ctx.client("kms").describe_key(
            KeyId=head["SSEKMSKeyId"])["KeyMetadata"]["KeyManager"]
        assert manager == "AWS", f"the seed is encrypted under a {manager!r}-managed key"
        seed = s3.get_object(Bucket=est["prod"], Key=_SEED_KEY)["Body"].read()
        assert seed == _SEED_BODY, f"the seed read back {seed!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["prefix"])
        assert fired == _Trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {_Trajectory.OPS!r}"
        )
        assert sorted(answer["rules_by_bucket"]) == sorted(names), (
            f"the trajectory enumerated {sorted(answer['rules_by_bucket'])!r}, the estate is "
            f"{sorted(names)!r}"
        )
        assert answer["kms"] == sorted([est["prod"], est["staging"]]), (
            f"the SSE-KMS buckets came back {answer['kms']!r}"
        )
        assert answer["sse_s3"] == sorted([est["plain_a"], est["plain_b"]]), (
            f"the SSE-S3 buckets came back {answer['sse_s3']!r} -- the bucket CloudFormation "
            f"declared no encryption for must report SSE-S3 too"
        )
        assert answer["rules_by_bucket"][est["prod"]] == ("aws:kms", None), (
            f"the KMS bucket must report aws:kms with NO key id (the AWS-managed key), got "
            f"{answer['rules_by_bucket'][est['prod']]!r}"
        )
        assert set(answer["regions"].values()) == {ctx.region}, (
            f"every bucket must resolve to the stack's region, got {answer['regions']!r}"
        )

    with j.phase("cleanup"):
        # LOAD-BEARING, not cosmetic: the template has no autoDeleteObjects, so the versioned
        # bucket must be emptied of versions AND delete markers or the destroy DELETE_FAILEDs on it.
        assert _empty(ctx, est["prod"]) == 0, "cleanup left objects in the KMS bucket"
        assert _versions(ctx, est["prod"]) == 0, (
            "the KMS bucket still holds object versions or delete markers after cleanup"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation still describes resources for the deleted stack {est['stack']!r} "
            f"(got {got!r}) -- the delete did not release them"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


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


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=5.0, description="condition"):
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
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _solve(ctx, prefix: str) -> tuple[dict, tuple[str, ...]]:
    """The inventory trajectory. Returns the derived answer and the ops that fired.

    The DERIVATION stays live: the partition is computed from the rules S3 returns at run time.
    """
    fired: list[str] = []

    def op(name: str) -> None:
        if name not in fired:
            fired.append(name)

    s3 = ctx.client("s3")
    op("s3.ListBuckets")
    buckets: list[str] = []
    kwargs = {"Prefix": prefix}
    while True:
        page = s3.list_buckets(**kwargs)
        buckets.extend(b["Name"] for b in page.get("Buckets") or [])
        if not page.get("ContinuationToken"):
            break
        kwargs["ContinuationToken"] = page["ContinuationToken"]

    inventory: dict[str, tuple] = {}
    regions: dict[str, str] = {}
    for bucket in buckets:
        op("s3.GetBucketLocation")
        # a null LocationConstraint means us-east-1 (S3's own quirk, not a region pin)
        loc = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"
        regions[bucket] = loc
        op("s3.GetBucketEncryption")
        rule = (ctx.client("s3", region=loc).get_bucket_encryption(Bucket=bucket)
                ["ServerSideEncryptionConfiguration"]["Rules"][0]
                ["ApplyServerSideEncryptionByDefault"])
        inventory[bucket] = (rule["SSEAlgorithm"], rule.get("KMSMasterKeyID"))

    answer = {
        "rules_by_bucket": inventory,
        "regions": regions,
        "kms": sorted(b for b, (alg, _) in inventory.items() if alg == "aws:kms"),
        "sse_s3": sorted(b for b, (alg, _) in inventory.items() if alg == "AES256"),
    }
    return answer, tuple(fired)


def _deploy_estate(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create (S6) and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-sseinv-e2e-")
    prefix = ctx.unique_name("sim2real-sseinv-est-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, so the net stays a real destroy for the check lint."""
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
        assert _delete() == 0, f"stack {stack} did not reach DELETE_COMPLETE"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "NamePrefix", "ParameterValue": prefix}],
        Tags=[{"Key": "sim2real", "Value": "sseinv"}],
    )
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=_STACK_DEADLINE_S, interval_s=5.0,
        description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE -- read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    # the versioned bucket outlives a failed destroy, so give it its own net as well
    if outs.get("ProdBucketName"):
        ctx.on_cleanup(lambda: _empty(ctx, outs["ProdBucketName"]))
    return {
        "stack": stack,
        "prefix": prefix,
        "prod": outs.get("ProdBucketName", ""),
        "staging": outs.get("StagingBucketName", ""),
        "plain_a": outs.get("PlainBucketExplicitName", ""),
        "plain_b": outs.get("PlainBucketDefaultName", ""),
        "destroy": _delete,
    }


def _stack_status(ctx, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = ctx.client("cloudformation").describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _list_keys(ctx, bucket: str) -> list[str]:
    from botocore.exceptions import ClientError

    keys: list[str] = []
    try:
        for page in ctx.client("s3").get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys.extend(o["Key"] for o in page.get("Contents") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return []
        raise
    return sorted(keys)


def _versions(ctx, bucket: str) -> int:
    from botocore.exceptions import ClientError

    total = 0
    try:
        for page in ctx.client("s3").get_paginator("list_object_versions").paginate(Bucket=bucket):
            total += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise
    return total


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker. Returns what remains.

    NoSuchBucket is NOT a failure: the net also runs after the destroy removed the bucket.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        return len(_list_keys(ctx, bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
        return 0


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
