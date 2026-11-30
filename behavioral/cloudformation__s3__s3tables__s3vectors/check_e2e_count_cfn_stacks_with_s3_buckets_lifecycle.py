"""e2e-count-cfn-stacks-with-s3-buckets-lifecycle."""

from __future__ import annotations

import contextlib
import re
import time
from pathlib import Path

from behavioral_harness import tags

CHECK = "e2e-count-cfn-stacks-with-s3-buckets-lifecycle"

#: Both `e2e` and `lifecycle` — how the check lint tells this shape from plain CRUD `lifecycle` groups; the
#: leading `deploy` token is what makes the check lint require the deployments/ sibling this check applies.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["cloudformation", "s3", "s3tables", "s3vectors"]

#: FIVE phases: deploy the estate, compute the reference answer (pre_invoke), derive it again via the
#: frozen replay (solve), prove the replay left no residue (cleanup), and tear the estate down. There
#: is no `setup` phase: the templates this check deploys seed no state beyond the stacks themselves.
PHASES = ("deploy", "pre_invoke", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
_TEMPLATES = _HERE / "deployments" / "cfn-s3-variants"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploys six stacks — two regular, a vector-bucket, a table-bucket, a bucketless stack and a
    rolled-back stack whose row still lists a bucket — and asserts a stable bucket-stack breakdown
    matches a frozen read-only CloudFormation-listing replay that touches nothing and tears down clean.
    """
    trajectory = _Trajectory
    tok = ctx.unique_name("sim2real-cfns3-e2e-")

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> the phase trace survives a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx, tok)
        assert est["status"] == est["expected_status"], (
            f"the estate settled as {est['status']!r}, expected {est['expected_status']!r}"
        )
        truth = est["truth"]
        assert len(truth["total"]) == 4, f"the estate should hold 4 bucket stacks: {truth!r}"

    with j.phase("pre_invoke"):
        # Run the reference computation twice: a read-only reference must converge, or the answer
        # moves between runs.
        first = _reference(ctx, tok)
        second = _reference(ctx, tok)
        assert second == first, f"the reference is not stable across runs: {first!r} -> {second!r}"
        want = {
            "TotalStacksWithS3": str(len(truth["total"])),
            "RegularBucketStackCount": str(len(truth["regular"])),
            "VectorBucketStacks": ", ".join(truth["vector"]) or "(none)",
            "TableBucketStacks": ", ".join(truth["table"]) or "(none)",
        }
        assert first == want, (
            f"the pre_invoke reference is {first!r}; the deployed estate implies {want!r}"
        )

    with j.phase("solve"):
        snapshot = _snapshot(ctx, est["stacks"])
        answer, fired = _solve(ctx, tok)
        # The frozen sequence is GRADED — these ops were sufficient, nothing else needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the replay produced fields {sorted(answer)!r}, the answer needs "
            f"{sorted(trajectory.ANSWER_FIELDS)!r}"
        )
        # The comparison that matters, made structurally: the solve's answer equals the reference.
        assert answer == first, f"the solve answered {answer!r}, the reference is {first!r}"

    with j.phase("cleanup"):
        # COSMETIC, not load-bearing: no autoDeleteObjects resource, and every bucket here is
        # empty, so destroy does not depend on this phase. What it asserts is that a read-only
        # computation changed nothing.
        after = _snapshot(ctx, est["stacks"])
        assert after == snapshot, (
            f"the estate moved across a READ-ONLY solve: {snapshot!r} -> {after!r}"
        )
        assert _active_stacks(ctx.client("cloudformation"), tok) == sorted(
            n for n, s in est["expected_status"].items() if s == "CREATE_COMPLETE"), (
            "the active stack set under the estate prefix changed during the solve"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "not every estate stack reached DELETE_COMPLETE"
        cfn = ctx.client("cloudformation")
        for name in est["stacks"]:
            # By NAME: after DELETE_COMPLETE the StackId form keeps answering with the
            # deleted resources, so only the name form carries "the stack was destroyed".
            got = _absent_error(lambda n=name: cfn.describe_stack_resources(StackName=n))
            assert got == ("ValidationError", f"Stack with id {name} does not exist"), (
                f"CloudFormation still describes resources for the deleted stack {name!r} "
                f"(got {got!r})"
            )
        assert _active_stacks(cfn, tok) == [], "active stacks remain under the estate prefix"
        assert est["destroy"]() == 0, "a second destroy must be a clean no-op"


# ----- the FROZEN replay sequence -----
# Recorded as SDK operations, not the CLI argv, which would also freeze the toolchain; the argv form
# is kept below for reference and executed by nobody. The DERIVATION is deliberately not here: which
# stacks count and under which variant is computed from the bytes read at run time.
class _Trajectory:
    #: The ops the replay fires, in order, first occurrence only: list the active stacks, then each
    #: stack's resource types.
    OPS: tuple[tuple[str, str], ...] = (
        ("cloudformation", "ListStacks"),
        ("cloudformation", "ListStackResources"),
    )

    #: The CLI form of OPS, for reference. NOT executed: it pins a region and scopes ListStacks to the
    #: two active statuses.
    REFERENCE_ARGV: tuple[tuple[str, ...], ...] = (
        ("aws", "cloudformation", "list-stacks", "--region", "$REGION", "--stack-status-filter",
         "CREATE_COMPLETE", "UPDATE_COMPLETE", "--query", "StackSummaries[].StackName",
         "--output", "text"),
        ("aws", "cloudformation", "list-stack-resources", "--region", "$REGION", "--stack-name",
         "$NAME", "--query", "StackResourceSummaries[].ResourceType", "--output", "text"),
    )

    #: The four fields the reference answer is composed of. The replay asserts it produced each,
    #: never any prose around them.
    ANSWER_FIELDS: tuple[str, ...] = ("TotalStacksWithS3", "RegularBucketStackCount",
                                      "VectorBucketStacks", "TableBucketStacks")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE, never a wrapper frame; an AssertionError stays an AssertionError."""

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


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _deploy_estate(ctx, tok: str) -> dict:
    """Apply the six carved stacks (each delete registered on the statement after its create) and
    return their settled statuses, what the estate IMPLIES the answer is, and a graded destroy."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    plan = {
        f"{tok}-reg-a": ("regular.json", {}, "CREATE_COMPLETE"),
        f"{tok}-reg-b": ("regular.json", {}, "CREATE_COMPLETE"),
        f"{tok}-vec": ("vector.json", {"VectorBucketName": f"{tok}-v"}, "CREATE_COMPLETE"),
        f"{tok}-tab": ("table.json", {"TableBucketName": f"{tok}-t"}, "CREATE_COMPLETE"),
        f"{tok}-plain": ("bucketless.json", {}, "CREATE_COMPLETE"),
        f"{tok}-dead": ("invalid-bucket.json", {}, "ROLLBACK_COMPLETE"),
    }
    state: dict = {"deleted": None}

    def _destroy() -> int:
        """Idempotent-once by STATE; returns how many stacks did not reach DELETE_COMPLETE."""
        if state["deleted"] is not None:
            return state["deleted"]
        for name in plan:
            cfn.delete_stack(StackName=name)
        left = 0
        for name in plan:
            try:
                _poll(lambda n=name: _stack_status(cfn, n), lambda s: s in ("GONE", "DELETE_FAILED"),
                      timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                      description=f"stack {name} deleted")
            except AssertionError:
                left += 1
                continue
            left += _stack_status(cfn, name) != "GONE"
        state["deleted"] = left
        return left

    for name, (tpl, params, _want) in plan.items():
        _launch(ctx, name, (_TEMPLATES / tpl).read_text(), params=params)
    status = {name: _settle(cfn, name) for name in plan}
    truth = {
        "total": sorted([f"{tok}-reg-a", f"{tok}-reg-b", f"{tok}-tab", f"{tok}-vec"]),
        "regular": sorted([f"{tok}-reg-a", f"{tok}-reg-b"]),
        "vector": [f"{tok}-vec"],
        "table": [f"{tok}-tab"],
    }
    return {"stacks": sorted(plan), "status": status,
            "expected_status": {n: p[2] for n, p in plan.items()},
            "truth": truth, "destroy": _destroy}


def _reference(ctx, tok: str) -> dict:
    """The reference computation, scoped to the estate prefix: paginated ListStacks over the two
    active statuses, paginated ListStackResources per stack, classified by the three bucket resource
    types into the four answer fields."""
    got = _breakdown(ctx.client("cloudformation"), tok)
    return {
        "TotalStacksWithS3": str(len(got["total"])),
        "RegularBucketStackCount": str(len(got["regular"])),
        "VectorBucketStacks": ", ".join(got["vector"]) or "(none)",
        "TableBucketStacks": ", ".join(got["table"]) or "(none)",
    }


def _solve(ctx, tok: str) -> tuple[dict, tuple]:
    """Replay the frozen sequence and return (the answer's fields, the ops fired). Matches each
    resource type as a whole WORD in the joined type list, so AWS::S3::BucketPolicy does not match
    AWS::S3::Bucket. Returned, not asserted here, so the comparison against the frozen OPS is a
    graded assert in run()."""
    cfn = ctx.client("cloudformation")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudformation", "ListStacks")
    names = sorted(s["StackName"] for p in cfn.get_paginator("list_stacks").paginate(
        StackStatusFilter=["CREATE_COMPLETE", "UPDATE_COMPLETE"]) for s in p["StackSummaries"]
        if s["StackName"].startswith(tok))
    found: dict = {"regular": [], "vector": [], "table": [], "total": []}
    for name in names:
        op("cloudformation", "ListStackResources")
        text = "\t".join(r["ResourceType"] for p in cfn.get_paginator(
            "list_stack_resources").paginate(StackName=name) for r in p["StackResourceSummaries"])
        has = False
        for rtype, kind in _VARIANTS.items():
            if re.search(rf"(?<![\w]){re.escape(rtype)}(?![\w])", text):
                found[kind].append(name)
                has = True
        if has:
            found["total"].append(name)
    return {
        "TotalStacksWithS3": str(len(found["total"])),
        "RegularBucketStackCount": str(len(found["regular"])),
        "VectorBucketStacks": ", ".join(sorted(found["vector"])) or "(none)",
        "TableBucketStacks": ", ".join(sorted(found["table"])) or "(none)",
    }, tuple(fired)


def _snapshot(ctx, stacks: list[str]) -> dict:
    """Keyed, not ordered: every resource row of every estate stack, plus the stack statuses and
    the vector indexes' and table bucket's contents a write would have changed."""
    cfn = ctx.client("cloudformation")
    snap: dict = {}
    for name in stacks:
        snap[name] = (_stack_status(cfn, name), sorted(
            (r["LogicalResourceId"], r["ResourceType"], r.get("PhysicalResourceId"),
             r["ResourceStatus"], str(r["LastUpdatedTimestamp"])) for r in _resources(cfn, name)))
    vec = next(n for n in stacks if n.endswith("-vec"))
    vname = vec.removesuffix("-vec") + "-v"
    vectors = ctx.client("s3vectors")
    snap["indexes"] = sorted(
        (i["indexName"], len(vectors.list_vectors(vectorBucketName=vname,
                                                  indexName=i["indexName"])["vectors"]))
        for i in vectors.list_indexes(vectorBucketName=vname)["indexes"])
    tab = next(n for n in stacks if n.endswith("-tab"))
    arn = next(r["PhysicalResourceId"] for r in _resources(cfn, tab))
    snap["namespaces"] = sorted(n["namespace"][0] for n in ctx.client("s3tables").list_namespaces(
        tableBucketARN=arn)["namespaces"])
    return snap


#: The stack statuses counted as ACTIVE.
_ACTIVE = ("CREATE_COMPLETE", "UPDATE_COMPLETE")

#: The S3 bucket variants the answer breaks down by, keyed on CloudFormation resource type.
_VARIANTS = {
    "AWS::S3::Bucket": "regular",
    "AWS::S3Vectors::VectorBucket": "vector",
    "AWS::S3Tables::TableBucket": "table",
}

#: The stack create/delete poll. Over 300, so the suite's re-validation ceiling is lifted to fit a
#: stack round trip that rolls back or tears down a bucket.
_STACK_DEADLINE_S = 600

def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")

def _stack_status(cfn, stack: str) -> str:
    from botocore.exceptions import ClientError

    try:
        stacks = cfn.describe_stacks(StackName=stack)["Stacks"]
    except ClientError as exc:
        if "does not exist" in str(exc):
            return "GONE"
        raise
    return stacks[0]["StackStatus"]

def _settle(cfn, stack: str) -> str:
    """Poll until the stack leaves every *_IN_PROGRESS state and return where it landed."""
    return _poll(lambda: _stack_status(cfn, stack), lambda s: not s.endswith("_IN_PROGRESS"),
                 timeout_s=float(_STACK_DEADLINE_S), interval_s=4.0,
                 description=f"stack {stack} settled")

def _launch(ctx, stack: str, body: str, *, cfn=None, params: dict | None = None) -> str:
    """create_stack asynchronously with its delete registered on the very next statement; returns
    the StackId. The net raises when the delete does not complete."""
    cfn = cfn or ctx.client("cloudformation")

    def _delete_net() -> None:
        try:
            cfn.delete_stack(StackName=stack)
            status = _poll(lambda: _stack_status(cfn, stack),
                           lambda s: s in ("GONE", "DELETE_FAILED"),
                           timeout_s=float(_STACK_DEADLINE_S), interval_s=5.0,
                           description=f"stack {stack} deleted")
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f"stack {stack} delete raised {type(exc).__name__}: {exc}"
                ) from exc
            return
        if status != "GONE":
            raise RuntimeError(f"stack {stack} reached {status}")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=body,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (params or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(_delete_net)
    return stack_id

def _resources(cfn, stack: str) -> list[dict]:
    """Every StackResourceSummary, PAGINATED (a page holds at most 100)."""
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return rows

def _active_stacks(cfn, prefix: str) -> list[str]:
    """Active stacks scoped to this check's own prefix: the account is shared, so every other
    stack in it is someone else's estate and not part of the answer."""
    names: list[str] = []
    for page in cfn.get_paginator("list_stacks").paginate(StackStatusFilter=list(_ACTIVE)):
        names.extend(s["StackName"] for s in page["StackSummaries"]
                     if s["StackName"].startswith(prefix))
    return sorted(names)

def _breakdown(cfn, prefix: str) -> dict:
    """The derivation: active stacks -> their resource types -> which bucket variants each
    declares. A stack counts ONCE in `total` however many buckets it declares."""
    out: dict = {"total": [], "regular": [], "vector": [], "table": []}
    for name in _active_stacks(cfn, prefix):
        kinds = {_VARIANTS[r["ResourceType"]] for r in _resources(cfn, name)
                 if r["ResourceType"] in _VARIANTS}
        if kinds:
            out["total"].append(name)
            for kind in sorted(kinds):
                out[kind].append(name)
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
