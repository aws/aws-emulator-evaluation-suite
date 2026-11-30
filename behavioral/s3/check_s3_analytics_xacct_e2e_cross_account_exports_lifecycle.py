"""s3-analytics-xacct-e2e-cross-account-exports-lifecycle."""

from __future__ import annotations

import contextlib
import sys
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-analytics-xacct-e2e-cross-account-exports-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: The subject service only; CloudFormation and STS are supporting infrastructure.
SERVICES = ["s3"]

#: No separate setup phase: the analytics configurations are properties of the template's bucket,
#: so they land in `deploy`. The task is read-only, so there is nothing to reset around the solve.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-analytics-xacct-exports" / "template.json"

#: Bound for the stack to reach a terminal state on create and on delete.
_STACK_DEADLINE_S = 600.0

#: The foreign account the export declares, built rather than spelled so no account-shaped literal
#: appears in the source.
_FOREIGN = "1" * 12

_ARM_IDS = ("CrossAccountExport", "NoExport", "OwnerAccountExport")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy a cross-account analytics export with CloudFormation, solve, clean up, and destroy.

    CloudFormation's flat DataExport.Destination must surface as Destination.S3BucketDestination,
    deleting the configurations must omit the list member, and the deleted stack must be gone.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        assert est["bucket"], f"the stack must publish the bucket name as an output; got {est!r}"
        owner = ctx.client("sts").get_caller_identity()["Account"]
        by_id = {c["Id"]: c for c in _configs(ctx, est["bucket"])}
        assert sorted(by_id) == sorted(_ARM_IDS), (
            f"the deployed bucket must carry exactly the three declared arms {sorted(_ARM_IDS)!r}; the "
            f"API reports {sorted(by_id)!r}"
        )
        # The IaC->API translation, which is what this phase exists for.
        xacct = by_id["CrossAccountExport"]["StorageClassAnalysis"]
        assert xacct == {"DataExport": {
            "OutputSchemaVersion": "V_1",
            "Destination": {"S3BucketDestination": {
                "Format": "CSV", "BucketAccountId": _FOREIGN, "Bucket": est["dest_arn"]}}}}, (
            f"CloudFormation's flat Destination {{BucketArn, BucketAccountId, Format}} must surface as "
            f"the nested Destination.S3BucketDestination with BucketArn renamed Bucket and the foreign "
            f"account verbatim; the API reports {xacct!r}"
        )
        own = by_id["OwnerAccountExport"]["StorageClassAnalysis"]["DataExport"]["Destination"][
            "S3BucketDestination"]
        assert own.get("BucketAccountId") == owner, (
            f"the owner arm's BucketAccountId came from Ref AWS::AccountId and must resolve to the "
            f"deploying account {owner!r}; the API reports {own!r}"
        )
        assert by_id["NoExport"] == {"Id": "NoExport", "StorageClassAnalysis": {}}, (
            f"an empty StorageClassAnalysis in the template must surface with no DataExport; the API "
            f"reports {by_id['NoExport']!r}"
        )

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["bucket"], trajectory.PREDICATE_PATH)
        # The derivation stays live: computed from the documents the API returned.
        assert answer["owner"] == owner, (
            f"the trajectory's GetCallerIdentity must name the deploying account; it named "
            f"{answer['owner']!r}"
        )
        assert answer["matches"] == [(est["bucket"], "CrossAccountExport", _FOREIGN)], (
            f"the predicate must select exactly the cross-account arm on the deployed bucket — "
            f"not the owner-account export beside it, not the analysis with no export; it selected "
            f"{answer['matches']!r} out of {answer['all_ids']!r}"
        )

    with j.phase("cleanup"):
        # Not needed for destroy (the bucket deletes with its configurations attached); asserted
        # because with none left the bucket must omit AnalyticsConfigurationList entirely.
        removed = _drop_configs(ctx, est["bucket"])
        assert removed == sorted(_ARM_IDS), (
            f"cleanup must remove exactly the three configurations the template created; it removed "
            f"{removed!r}"
        )
        body = _list_body(ctx, est["bucket"])
        assert body == {"IsTruncated": False}, (
            f"after cleanup the bucket must answer IsTruncated=False and OMIT AnalyticsConfigurationList, "
            f"not return it empty; the body is {body!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted through CloudFormation: bucket absence is not promptly observable through S3
        # after DELETE_COMPLETE.
        code, message = _absent_code(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        want = f"Stack with id {est['stack']} does not exist"
        assert message == want, (
            f"the ValidationError must carry the exact message {want!r}; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== self-contained helpers =====
# The fixed call sequence, as SDK operations rather than CLI argv. Which configuration is
# cross-account is still computed at run time from the documents the API returns.
class _Trajectory:
    #: The operations the call sequence issues, in first-issue order.
    OPS = (
        ("sts", "GetCallerIdentity"),
        ("s3", "ListBuckets"),
        ("s3", "ListBucketAnalyticsConfigurations"),
    )

    #: The equivalent CLI commands, not executed. Their JMESPath filter is
    #: `AnalyticsConfigurationList[?<path>!=null && <path>!='<owner>'].[Id,<path>]` over PREDICATE_PATH.
    UPSTREAM_ARGV = (
        ("aws", "sts", "get-caller-identity", "--query", "Account", "--output", "text"),
        ("aws", "s3api", "list-buckets", "--query", "Buckets[].Name", "--output", "text"),
        ("aws", "s3api", "list-bucket-analytics-configurations", "--bucket", "$B",
         "--query", "<filter above>", "--output", "text"),
    )

    #: The field the predicate reads, as a path the check walks structurally.
    PREDICATE_PATH = ("StorageClassAnalysis", "DataExport", "Destination", "S3BucketDestination",
                      "BucketAccountId")

    #: What CloudFormation is given versus what the S3 API reports for the same export.
    CFN_TO_API_DESTINATION = {
        "cfn": "DataExport.Destination -> {BucketArn, BucketAccountId, Format}",
        "api": "Destination.S3BucketDestination -> {Bucket, BucketAccountId, Format}",
    }


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the phase in each failure's message; an AssertionError stays an AssertionError.

    Other exceptions are re-raised as _PhaseError with their original text interpolated.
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
        """Print the per-phase verdicts; run from on_cleanup so it survives a timeout."""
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
    """(code, message) of the error fn() raises; a success fails the check — for an ABSENCE."""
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


def _empty(ctx, bucket: str) -> int:
    """Delete every object version and delete marker; return how many objects remain.

    NoSuchBucket counts as empty: this also runs during cleanup after the stack is destroyed.
    """
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        return sum(len(p.get("Contents") or [])
                   for p in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return 0
        raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"could not empty {bucket}: {type(exc).__name__}: {exc}") from exc
    return -1


def _all_bucket_names(s3) -> list[str]:
    """Every bucket in the account, following ContinuationToken (ListBuckets paginates)."""
    names: list[str] = []
    token = None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names




def _deploy(ctx) -> dict:
    """Create the stack, registering its delete before the create; return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2eana-")
    bucket = ctx.unique_name("sim2real-scn-e2eana-b-")
    dest_arn = f"arn:aws:s3:::{ctx.unique_name('sim2real-scn-e2eana-dst-')}"
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once and cache the result; later calls return it."""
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
        """The on_cleanup hook: raises when the stack is not deleted."""
        if _delete() != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    def _empty_net() -> None:
        """Empty the bucket before the stack delete runs; LIFO pops this FIRST."""
        if _empty(ctx, bucket) != 0:
            raise RuntimeError(f"could not empty {bucket}; the stack delete will fail on it")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    ctx.on_cleanup(_empty_net)   # pops first
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[
            {"ParameterKey": "AnalyticsBucketName", "ParameterValue": bucket},
            {"ParameterKey": "DestinationBucketArn", "ParameterValue": dest_arn},
            {"ParameterKey": "ForeignAccountId", "ParameterValue": _FOREIGN},
        ],
    )
    # Poll for ANY terminal state, then assert on success, so a rollback reports its status rather than
    # spinning out the whole deadline.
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
    return {"stack": stack, "bucket": outs.get("AnalyticsBucketName", ""), "dest_arn": dest_arn,
            "destroy": _delete}


def _list_body(ctx, bucket: str) -> dict:
    """The ListBucketAnalyticsConfigurations body minus ResponseMetadata; key presence matters."""
    resp = ctx.client("s3").list_bucket_analytics_configurations(Bucket=bucket)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


def _configs(ctx, bucket: str) -> list[dict]:
    """Every analytics configuration, following NextContinuationToken (boto3 has no paginator)."""
    s3 = ctx.client("s3")
    out: list[dict] = []
    token = None
    while True:
        kwargs = {"Bucket": bucket}
        if token:
            kwargs["ContinuationToken"] = token
        resp = s3.list_bucket_analytics_configurations(**kwargs)
        out += resp.get("AnalyticsConfigurationList") or []
        if not resp.get("IsTruncated"):
            return out
        token = resp["NextContinuationToken"]


def _drop_configs(ctx, bucket: str) -> list[str]:
    """Delete every analytics configuration on the bucket and return the ids removed, sorted."""
    s3 = ctx.client("s3")
    removed = sorted(c["Id"] for c in _configs(ctx, bucket))
    for cfg_id in removed:
        s3.delete_bucket_analytics_configuration(Bucket=bucket, Id=cfg_id)
    return removed


def _solve(ctx, want_bucket: str, path: tuple[str, ...]) -> tuple[dict, tuple]:
    """Run the call sequence and return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is an assertion in run().
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("sts", "GetCallerIdentity")
    owner = ctx.client("sts").get_caller_identity()["Account"]

    # The per-bucket walk is restricted to this check's bucket: the account can hold unrelated
    # buckets, which must not affect the answer.
    op("s3", "ListBuckets")
    names = _all_bucket_names(s3)
    assert want_bucket in names, (
        f"the deployed bucket {want_bucket!r} must appear in ListBuckets before the walk can find it; "
        f"the account lists {len(names)} buckets"
    )

    op("s3", "ListBucketAnalyticsConfigurations")
    configs = _configs(ctx, want_bucket)
    matches = []
    for cfg in configs:
        node = cfg
        for key in path:
            node = (node or {}).get(key)
        if node is not None and node != owner:
            matches.append((want_bucket, cfg["Id"], node))
    return {"owner": owner, "all_ids": sorted(c["Id"] for c in configs),
            "matches": sorted(matches)}, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
