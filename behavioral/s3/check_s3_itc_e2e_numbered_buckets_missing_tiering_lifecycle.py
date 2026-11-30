"""s3-itc-e2e-numbered-buckets-missing-tiering-lifecycle."""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path

from behavioral_harness import tags


CHECK = "s3-itc-e2e-numbered-buckets-missing-tiering-lifecycle"

GROUP = "deploy-e2e-lifecycle"

#: CloudFormation is only the deploy/destroy front-end.
SERVICES = ["s3"]

#: No setup phase: the tiering, metrics and lifecycle configurations are bucket properties.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "s3-itc-numbered-buckets" / "template.json"

#: The declared wait for stack create/delete.
_STACK_DEADLINE_S = 600.0

#: What CloudFormation's FLAT Prefix + TagFilters must become on the API: a nested And block.
_BUCKET1_CONFIG = {
    "Id": "MyIntelligentTieringConfig",
    "Filter": {"And": {"Prefix": "documents/",
                       "Tags": [{"Key": "department", "Value": "finance"}]}},
    "Status": "Enabled",
    "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"},
                 {"Days": 180, "AccessTier": "DEEP_ARCHIVE_ACCESS"}],
}


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:e2e",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Deploy three numbered buckets, derive that bucket2 and bucket3 lack Intelligent-Tiering, drop
    bucket1's configuration so all three lack one, then destroy the stack cleanly.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    with j.phase("deploy"):
        est = _deploy(ctx)
        want = {k: f"{est['base']}-{k}" for k in ("bucket1", "bucket2", "bucket3", "bucketlogs")}
        assert {k: est[k] for k in want} == want, (
            f"the stack must publish the four bucket names as outputs; it published {est!r}"
        )
        s3 = ctx.client("s3")
        b1 = s3.list_bucket_intelligent_tiering_configurations(Bucket=want["bucket1"])
        assert b1.get("IntelligentTieringConfigurationList") == [_BUCKET1_CONFIG], (
            f"CloudFormation's flat Prefix + TagFilters must surface as exactly {_BUCKET1_CONFIG!r}; "
            f"bucket1 lists {b1.get('IntelligentTieringConfigurationList')!r}"
        )
        metrics = [m["Id"] for m in s3.list_bucket_metrics_configurations(
            Bucket=want["bucket2"]).get("MetricsConfigurationList") or []]
        assert metrics == ["EntireBucketMetrics"], f"bucket2 must carry its metrics configuration; got {metrics!r}"
        rules = s3.get_bucket_lifecycle_configuration(Bucket=want["bucket3"])["Rules"]
        assert len(rules) == 6, f"bucket3 must carry the six lifecycle rules; it has {len(rules)}: {rules!r}"
        for name in (want["bucket2"], want["bucket3"]):
            vs = s3.get_bucket_versioning(Bucket=name).get("Status")
            assert vs == "Enabled", f"{name!r} is declared versioned; GetBucketVersioning reports {vs!r}"

    with j.phase("solve"):
        answer, fired = _solve(ctx, est["base"] + "-")
        assert answer["enumerated"] == sorted(want.values()), (
            f"the enumeration must find exactly the four deployed buckets; it found {answer['enumerated']!r}"
        )
        assert answer["candidates"] == [want["bucket1"], want["bucket2"], want["bucket3"]], (
            f"the bucket<digit> filter must keep bucket1..3 and drop the sibling; kept {answer['candidates']!r}"
        )
        assert answer["missing"] == [want["bucket2"], want["bucket3"]], (
            f"exactly two numbered buckets, bucket2 and bucket3, have no Intelligent-Tiering "
            f"configuration; the derivation named {answer['missing']!r}"
        )

    with j.phase("cleanup"):
        # The reverse transition: the same derivation must now name every numbered bucket.
        status = s3.delete_bucket_intelligent_tiering_configuration(
            Bucket=want["bucket1"], Id=_BUCKET1_CONFIG["Id"])["ResponseMetadata"]["HTTPStatusCode"]
        assert status == 204, f"DeleteBucketIntelligentTieringConfiguration must answer 204; got {status!r}"
        after, _ = _solve(ctx, est["base"] + "-")
        assert after["missing"] == [want["bucket1"], want["bucket2"], want["bucket3"]], (
            f"with bucket1's configuration deleted all three numbered buckets lack one; the "
            f"derivation named {after['missing']!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted through CloudFormation by stack name; bucket absence is not promptly
        # assertable through S3.
        code, message = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"the deleted stack's ValidationError must name it; got {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# The solve call sequence as SDK operations; which numbered bucket lacks a configuration is computed
# at run time.
class _Trajectory:
    #: Operations in first-issue order.
    OPS = (
        ("s3", "ListBuckets"),
        ("s3", "ListBucketIntelligentTieringConfigurations"),
    )

    #: The equivalent shell, never executed. Its name filter spans every bucket in the account;
    #: the replay applies the same "bucket followed by a digit" rule under its own unique prefix.
    UPSTREAM_ARGV = (
        ("aws", "s3api", "list-buckets", "--query",
         "sort_by(Buckets[?starts_with(Name, 'bucket') && Name >= 'bucket0' && Name < 'bucket:'], &Name)[].Name",
         "--output", "text"),
        ("aws", "s3api", "list-bucket-intelligent-tiering-configurations", "--bucket", "$b",
         "--query", "IntelligentTieringConfigurationList", "--output", "text"),
    )


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Names the failing phase in the exception message, keeping AssertionError distinct from
    other errors and preserving the original error text."""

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
        """Printed from on_cleanup, so the phase summary survives a timeout."""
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
    """(code, message) of the error fn() raises; a success fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy(ctx) -> dict:
    """Apply the template; register the delete BEFORE the create and return the outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-scn-e2eitc-")
    base = ctx.unique_name("sim2real-scn-e2eitc-b-")
    state = {"deleted": None}

    def _delete() -> int:
        """Delete the stack once; later calls return the first result."""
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
        """Cleanup wrapper around _delete; a stack that fails to delete raises."""
        try:
            rc = _delete()
        except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
            if "NoSuchBucket" not in str(exc):
                raise RuntimeError(f"stack {stack} delete raised {type(exc).__name__}: {exc}") from exc
            return
        if rc != 0:
            raise RuntimeError(f"stack {stack} did not reach DELETE_COMPLETE")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": "BaseName", "ParameterValue": base}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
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
    return {
        "stack": stack,
        "base": base,
        "bucket1": outs.get("Bucket1Name", ""),
        "bucket2": outs.get("Bucket2Name", ""),
        "bucket3": outs.get("Bucket3Name", ""),
        "bucketlogs": outs.get("SiblingName", ""),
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


def _solve(ctx, prefix: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence; return (the derived answer, the ops it fired).

    Returned rather than asserted here so every comparison is a graded assertion in run().
    """
    s3 = ctx.client("s3")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    # Step 1: enumerate buckets under the replay's own prefix, paginated. ListBuckets can lag a
    # fresh create, so the enumeration polls until all four deployed buckets are visible.
    op("s3", "ListBuckets")
    enumerated = _poll(lambda: sorted(_bucket_names_with_prefix(s3, prefix)),
                       lambda got: len(got) >= 4, timeout_s=60.0, interval_s=2.0,
                       description=f"ListBuckets shows the deployed buckets under {prefix!r}")
    # Step 2: the scenario's name filter, `bucket` followed by a digit.
    numbered = re.compile(re.escape(prefix) + r"bucket[0-9]")
    candidates = sorted(n for n in enumerated if numbered.match(n))

    # Step 3: a bucket is MISSING a configuration iff the list key is absent (the CLI's `None`).
    missing: list[str] = []
    for bucket in candidates:
        op("s3", "ListBucketIntelligentTieringConfigurations")
        page = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket)
        if "IntelligentTieringConfigurationList" not in page:
            missing.append(bucket)
    return {"enumerated": enumerated, "candidates": candidates, "missing": missing}, tuple(fired)


def _bucket_names_with_prefix(s3, prefix: str) -> list[str]:
    """Every bucket whose name starts with prefix, following ContinuationToken."""
    names: list[str] = []
    kwargs = {"Prefix": prefix}
    while True:
        resp = s3.list_buckets(**kwargs)
        names += [b["Name"] for b in resp.get("Buckets") or []]
        token = resp.get("ContinuationToken")
        if not token:
            return names
        kwargs["ContinuationToken"] = token


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
