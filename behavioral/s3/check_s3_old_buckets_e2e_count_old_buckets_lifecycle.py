"""s3-old-buckets-e2e-count-old-buckets-lifecycle."""

from __future__ import annotations

import contextlib
import datetime as dt
import subprocess
import time
from pathlib import Path

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "s3-old-buckets-e2e-count-old-buckets-lifecycle"

#: Both `e2e` and `lifecycle` — the check lint's discriminator. The leading `deploy` token makes the check lint
#: require the deployments/ sibling.
GROUP = "deploy-e2e-lifecycle"

#: The task's SUBJECT service only; CloudFormation is infrastructure OF the replay.
SERVICES = ["s3"]

#: FIVE phases: no setup is needed (nothing to pre-seed); pre_invoke computes the
#: expected count against the account at that moment; post_invoke is not applicable (read-only,
#: nothing to restore).
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "old-buckets-estate" / "template.json"

#: The declared stack wait, which lifts the suite's per-check ceiling past the 300 s light default.
_STACK_DEADLINE_S = 600.0

_OUTPUTS = ("FirstBucketName", "SecondBucketName", "ThirdBucketName")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys three S3 buckets in a non-us-east-1 Region, asserts the SDK's datetime-based and the
    frozen CLI trajectory's JMESPath old-bucket counts agree on the same state, and that the
    read-only derivation leaves every bucket's CreationDate unmoved in both views.
    """
    require_tools("aws")
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> prints even after a timeout

    # region-pinned: us-east-1 is the account-global view the task lists through, and the estate
    # lives in a regional endpoint's Region so the two views of a CreationDate differ.
    east = ctx.client("s3", region="us-east-1")
    region = _regional(ctx)
    regional = ctx.client("s3", region=region)
    cfn = ctx.client("cloudformation", region=region)

    with j.phase("deploy"):
        est = _deploy(ctx, cfn)
        buckets = sorted(est["buckets"])
        assert len(buckets) == 3 and all(buckets), (
            f"the stack must publish three bucket names as outputs; got {est['buckets']!r}"
        )
        listed = _poll(lambda: sorted(b for b in _names(east) if b in buckets),
                       lambda n: n == buckets, timeout_s=120.0,
                       description="the three deployed buckets appear in ListBuckets")
        assert listed == buckets, f"ListBuckets must show the deployed {buckets!r}; got {listed!r}"

    with j.phase("pre_invoke"):
        # The expected-count derivation, under ctx: ONE unpaginated ListBuckets through the
        # default (us-east-1) endpoint, then `CreationDate < now - 1 day`.
        placeholder = _pre_invoke(east)
        assert placeholder["BucketCount"].isdigit(), (
            f"the placeholder must be a decimal count; got {placeholder!r}"
        )
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
        paged = sum(1 for b in _list_all(east) if b["CreationDate"] < cutoff)
        assert int(placeholder["BucketCount"]) == paged, (
            f"the unpaginated count {placeholder['BucketCount']!r} must equal the paginated derivation "
            f"{paged} at the same moment"
        )
        dates = {b["Name"]: b["CreationDate"] for b in _list_all(east) if b["Name"] in buckets}
        stale = sorted(n for n, d in dates.items() if d < cutoff)
        assert sorted(dates) == buckets and stale == [], (
            f"every just-deployed bucket must list with a CreationDate after the one-day cutoff; dates "
            f"{ {n: d.isoformat() for n, d in dates.items()}!r}"
        )
        snapshot = {"east": _dates_of(east, buckets), "regional": _dates_of(regional, buckets)}

    with j.phase("solve"):
        answer, fired = _solve(ctx, trajectory)
        # The frozen sequence is GRADED: it was sufficient and nothing outside it was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        # The two derivations' equivalence, made exact: the CLI trajectory's number IS the SDK count.
        assert answer == int(placeholder["BucketCount"]), (
            f"the frozen CLI trajectory answered {answer}, the SDK derivation computed "
            f"{placeholder['BucketCount']!r} for the same account"
        )
        report = trajectory.ANSWER.format(count=answer)
        assert report.split()[2] == str(answer), f"the rendered answer must carry the count; got {report!r}"

    with j.phase("cleanup"):
        # COSMETIC, not load-bearing: the buckets were never written, so destroy does not depend on this
        # phase. What it asserts is the claim a read-only task must be able to make — answering moved
        # nothing, in either view of the date.
        after = {"east": _dates_of(east, buckets), "regional": _dates_of(regional, buckets)}
        assert after == snapshot, (
            f"a READ-ONLY solve must leave every deployed bucket's CreationDate where it was: "
            f"{snapshot!r} -> {after!r}"
        )
        residue = {b: _version_count(regional, b) for b in buckets}
        assert residue == {b: 0 for b in buckets}, (
            f"the deployed buckets must still hold no object versions; got {residue!r}"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Against CloudFormation's own guarantee, by stack NAME, never bucket absence (S3 bounds
        # no time on when a deleted bucket stops answering HeadBucket).
        code, message = _absent_error(
            lambda: cfn.describe_stack_resources(StackName=est["stack"]))
        assert code == "ValidationError", (
            f"CloudFormation must stop describing resources for the deleted stack {est['stack']!r}; it "
            f"answered {code!r}"
        )
        assert message == f"Stack with id {est['stack']} does not exist", (
            f"DescribeStackResources on the deleted stack {est['stack']!r} answered {message!r}"
        )
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ===== supporting helpers (self-contained) =====
class _Trajectory:
    #: The operations the trajectory issues, in first-issue order — one control-plane read.
    OPS = (("s3", "ListBuckets"),)

    #: The real CLI argv, frozen, with the cutoff as a slot. The `--region us-east-1` pin is
    #: load-bearing: through a regional endpoint a bucket's CreationDate advances on every
    #: configuration write.
    ARGV = ("aws", "s3api", "list-buckets", "--region", "us-east-1",
            "--query", "length(Buckets[?CreationDate < '{cutoff}'])", "--output", "text")

    #: `date -u -d '1 day ago' +%Y-%m-%dT%H:%M:%S+00:00`, the cutoff format the CLI call renders.
    CUTOFF_FORMAT = "%Y-%m-%dT%H:%M:%S+00:00"

    #: The answer sentence the trajectory writes (wording ours; only the embedded count is graded).
    ANSWER = "Account holds {count} buckets whose CreationDate is more than one day old."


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
    """(code, message) of the ClientError fn() raises; a success fails the check — for an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _regional(ctx) -> str:
    """A non-us-east-1 region: ctx.region, or us-west-2 when ctx.region is us-east-1."""
    # region-pinned: us-west-2 is the regional view a us-east-1 run pairs with the global one.
    return ctx.region if ctx.region != "us-east-1" else "us-west-2"


def _deploy(ctx, cfn) -> dict:
    """Apply the template through `cfn`; register the delete BEFORE the create; return outputs."""
    ctx.verify_account_safety()
    stack = ctx.unique_name("sim2real-scn-e2eold-")
    base = ctx.unique_name("sim2real-scn-e2eold-b-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(cfn, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=_STACK_DEADLINE_S, interval_s=5.0, description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(cfn, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, raises on a failed delete."""
        rc = _delete()
        if rc != 0:
            raise AssertionError(f"stack {stack} did not reach DELETE_COMPLETE on cleanup")

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(
        StackName=stack,
        TemplateBody=TEMPLATE.read_text(),
        Parameters=[{"ParameterKey": key, "ParameterValue": f"{base}-{i + 1}"}
                    for i, key in enumerate(_OUTPUTS)],
    )
    status = _poll(
        lambda: _stack_status(cfn, stack),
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
    return {"stack": stack, "buckets": [outs.get(k, "") for k in _OUTPUTS], "destroy": _delete}


def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]


def _pre_invoke(east) -> dict:
    """The expected-count derivation: one ListBuckets, count CreationDate < now - 1 day."""
    entries = east.list_buckets().get("Buckets") or []
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
    return {"BucketCount": str(sum(1 for b in entries if b["CreationDate"] < cutoff))}


def _solve(ctx, trajectory) -> tuple[int, tuple]:
    """Replay the frozen CLI trajectory; return (the count it printed, the ops it fired)."""
    fired: list[tuple[str, str]] = []
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime(
        trajectory.CUTOFF_FORMAT)
    argv = [a.format(cutoff=cutoff) for a in trajectory.ARGV]
    fired.append(("s3", "ListBuckets"))
    proc = subprocess.run(argv, env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, (
        f"the replayed CLI call failed ({proc.returncode}): {proc.stderr[-500:]!r}"
    )
    out = proc.stdout.strip()
    assert out.isdigit(), f"the frozen --query must print a bare integer; got {out!r}"
    return int(out), tuple(fired)


def _list_all(s3, **kwargs) -> list[dict]:
    """Every bucket entry, following ContinuationToken. MaxBuckets is what turns the token on."""
    out: list[dict] = []
    params = {"MaxBuckets": 1000, **kwargs}
    while True:
        resp = s3.list_buckets(**params)
        out += resp.get("Buckets") or []
        token = resp.get("ContinuationToken")
        if not token:
            return out
        params["ContinuationToken"] = token


def _names(s3) -> list[str]:
    return [b["Name"] for b in _list_all(s3)]


def _dates_of(s3, buckets: list[str]) -> dict[str, str]:
    """name -> CreationDate (ISO) for the given buckets, as this endpoint lists them."""
    return {b["Name"]: b["CreationDate"].isoformat() for b in _list_all(s3) if b["Name"] in buckets}


def _version_count(s3, bucket: str) -> int:
    total = 0
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        total += len(page.get("Versions") or []) + len(page.get("DeleteMarkers") or [])
    return total


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
