"""ec2mr-cfnres-e2e-describe-stack-resources-lifecycle."""

from __future__ import annotations

import contextlib
import time
import urllib.parse
from pathlib import Path

from behavioral_harness import tags

CHECK = "ec2mr-cfnres-e2e-describe-stack-resources-lifecycle"

#: Both `e2e` and `lifecycle`, which is how the check lint tells this shape from the shipped checks whose
#: GROUP is plain `lifecycle`; the leading `deploy` token is what makes the check lint require the
#: deployments/ sibling this check applies.
GROUP = "deploy-e2e-lifecycle"

SERVICES = ["cloudformation", "sqs", "ssm"]

#: FOUR phases, and the omissions are recorded rather than faked. `deploy`, `solve` and `destroy` are
#: always owed; `cleanup` here is the read-only job's residue proof. A `setup` phase is omitted
#: because this scenario seeds no prior state for one to converge on; inventing one would assert
#: something never claimed.
PHASES = ("deploy", "solve", "cleanup", "destroy")

_HERE = Path(__file__).parent
TEMPLATE = _HERE / "deployments" / "cfnres-stack" / "template.json"

#: The stack teardown poll. Over 300, so behavioral_validate._declared_deadline_s lifts this suite's
#: re-validation ceiling — a deploy-and-destroy replay genuinely needs it.
_DESTROY_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Deploy a stack, derive its resource count and answer resource from a live read of it, prove a
    read-only re-read left no residue, then destroy it and prove CloudFormation no longer describes
    its resources by name.
    """
    trajectory = _Trajectory

    j = _Journal(PHASES)
    ctx.on_cleanup(j.dump)  # registered FIRST -> pops LAST -> the phase trace survives a timeout

    with j.phase("deploy"):
        est = _deploy_estate(ctx)
        assert est["outputs"]["ResourceCount"] == "3", (
            f"the template's declared count output is {est['outputs']['ResourceCount']!r}; the "
            f"replay's derived count is reconciled against it, so it has to arrive"
        )
        queue_url = urllib.parse.urlsplit(est["outputs"]["QueueUrl"])
        assert queue_url.scheme in ("http", "https") and queue_url.hostname, (
            f"the stack's QueueUrl output is {est['outputs']['QueueUrl']!r}, not an http(s) URL "
            f"with a host"
        )
        assert est["outputs"]["AnswerParamName"], "the stack produced no AnswerParamName output"

    with j.phase("solve"):
        snapshot = _resource_snapshot(ctx, est["stack"])
        answer, fired = _solve(ctx, est["stack"])
        # The frozen sequence is GRADED, not decoration — this is the claim that these
        # ops were sufficient and that nothing outside them was needed.
        assert fired == trajectory.OPS, (
            f"the trajectory fired {fired!r}, the frozen sequence is {trajectory.OPS!r}"
        )
        assert sorted(answer) == sorted(trajectory.ANSWER_FIELDS), (
            f"the replay produced fields {sorted(answer)!r}, the task's answer needs "
            f"{sorted(trajectory.ANSWER_FIELDS)!r}"
        )
        assert answer["status"] == "CREATE_COMPLETE", (
            f"the replay read stack status {answer['status']!r}"
        )
        # The DERIVED count, reconciled against the template's own declaration rather than a frozen
        # number: a constant here would pass against an emulator that returned the wrong resource set.
        assert answer["count"] == int(est["outputs"]["ResourceCount"]), (
            f"the replay counted {answer['count']} resources and the applied template declares "
            f"{est['outputs']['ResourceCount']} — the count IS the task's answer"
        )
        assert answer["answer_resource_id"] == est["outputs"]["AnswerParamName"], (
            f"the replay named {answer['answer_resource_id']!r} as the answer resource; the stack's "
            f"own output says {est['outputs']['AnswerParamName']!r}"
        )
        assert answer["resource_types"] == ["AWS::SQS::Queue", "AWS::SSM::Parameter"], (
            f"the replay saw resource types {answer['resource_types']!r}"
        )

    with j.phase("cleanup"):
        # COSMETIC, not load-bearing: the carve retains no autoDeleteObjects-style custom resource, so
        # phase 4 does not depend on this phase having run. What it DOES assert is the thing a
        # read-only task must be able to claim — that solving it mutated nothing.
        after = _resource_snapshot(ctx, est["stack"])
        assert after == snapshot, (
            f"the resource snapshot moved across a read-only solve: {snapshot!r} -> {after!r} — a "
            f"read-only replay must not write to the estate it only reads"
        )
        depth = _queue_depth(ctx, est["outputs"]["QueueUrl"])
        assert depth == 0, (
            f"the queue holds {depth} message(s) after a read-only solve; nothing in the replay sends"
        )

    with j.phase("destroy"):
        assert est["destroy"]() == 0, "stack deletion did not reach DELETE_COMPLETE"
        # Asserted against CloudFormation's OWN guarantee and BY NAME: the same read addressed
        # by the full STACK ID keeps succeeding after DELETE_COMPLETE and still returns the deleted
        # resources, so the id form would assert nothing here — the name form is the one that carries
        # "the stack was destroyed". Absence is never asserted through the owning data service: SQS
        # puts no bound on when a deleted queue stops answering.
        got = _absent_error(
            lambda: ctx.client("cloudformation").describe_stack_resources(StackName=est["stack"])
        )
        assert got == ("ValidationError", f"Stack with id {est['stack']} does not exist"), (
            f"CloudFormation answered {got!r} for the deleted stack {est['stack']!r} — the delete "
            f"did not release it by name"
        )
        # A real second call, not the memoized helper: DeleteStack on an already-deleted stack
        # name must still answer 200 rather than raise, so a target that errors on a repeat
        # delete fails here even though the helper above never calls AWS twice.
        second = ctx.client("cloudformation").delete_stack(StackName=est["stack"])
        assert second["ResponseMetadata"]["HTTPStatusCode"] == 200, (
            f"a second DeleteStack on the already-deleted stack {est['stack']!r} answered "
            f"{second['ResponseMetadata']['HTTPStatusCode']!r}, not 200 — DeleteStack must stay "
            f"idempotent on a stack that no longer exists"
        )


# ===== self-contained helpers =====
# ----- the fixed replay sequence -----
# A live model synthesising calls at run time cannot be an oracle, because nothing can be graded
# against a non-deterministic sequence, so the sequence below is fixed rather than derived on each
# run.
#
# Recorded as SDK operations rather than CLI argv: the same CLI command emits different bytes across
# tool versions, so the expected outcome would move with the toolchain rather than the service.
#
# The DERIVATIONS are deliberately NOT here. Which resource the answer names, and how many resources
# the stack holds, are computed in the check from the bytes read at run time — a frozen count would
# turn the answer into a constant, and the replay would then pass against a target whose
# ListStackResources returned the wrong set.
class _Trajectory:
    #: The ops the replay must fire, in order, first occurrence only: a status read, then the
    #: resource listing; the last two resolve the derived physical ids in their owning services,
    #: which is what makes an id more than a string.
    OPS: tuple[tuple[str, str], ...] = (
        ("cloudformation", "DescribeStacks"),
        ("cloudformation", "ListStackResources"),
        ("sqs", "GetQueueAttributes"),
        ("ssm", "GetParameter"),
    )

    #: The shape of the answer under test: the resource kinds, the physical id of the interesting
    #: resource, the total count and the stack's status. The replay asserts it produced each FIELD,
    #: never any particular prose.
    ANSWER_FIELDS: tuple[str, ...] = ("status", "count", "answer_resource_id", "resource_types")


class _PhaseError(Exception):
    """A non-assertion failure, re-raised with its phase named and its own message preserved."""


class _Journal:
    """Phase attribution for an engine that records ONE verdict per check. The name rides in the
    exception MESSAGE, never a wrapper frame: only the last few formatted traceback entries survive.
    An AssertionError stays an AssertionError, so a mismatch is not relabelled as an error."""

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


def _poll(probe, predicate, *, timeout_s=240.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check (for asserting an ABSENCE)."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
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


def _deploy_estate(ctx) -> dict:
    """Apply the carved template, registering the delete BEFORE the create runs, and return outputs."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-behav-cfnres-lc-")
    state = {"deleted": None}

    def _delete() -> int:
        """Idempotent-once by STATE, not structure, so the net stays a real destroy for the check lint."""
        if state["deleted"] is not None:
            return state["deleted"]
        cfn.delete_stack(StackName=stack)
        try:
            _poll(lambda: _stack_status(ctx, stack), lambda s: s in ("GONE", "DELETE_FAILED"),
                  timeout_s=float(_DESTROY_DEADLINE_S), interval_s=5.0,
                  description=f"stack {stack} deleted")
        except AssertionError:
            state["deleted"] = 1
            return 1
        state["deleted"] = 0 if _stack_status(ctx, stack) == "GONE" else 1
        return state["deleted"]

    def _delete_net() -> None:
        """The on_cleanup slot: same body, except a benign not-found (the create never ran) is
        swallowed and every other failure, including a delete that never reached DELETE_COMPLETE,
        raises — a failed teardown must be visible, not merely printed."""
        from botocore.exceptions import ClientError

        try:
            rc = _delete()
        except ClientError as exc:
            if "does not exist" in str(exc):
                return
            raise
        assert rc == 0, f"stack {stack} did not reach DELETE_COMPLETE during teardown"

    ctx.on_cleanup(_delete_net)  # BEFORE the create: a check killed mid-apply otherwise strands it
    cfn.create_stack(StackName=stack, TemplateBody=TEMPLATE.read_text())
    status = _poll(
        lambda: _stack_status(ctx, stack),
        lambda s: s in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                        "GONE"),
        timeout_s=300.0, interval_s=5.0, description=f"stack {stack} reached a terminal state")
    assert status == "CREATE_COMPLETE", (
        f"stack {stack} reached {status!r}, not CREATE_COMPLETE — read its stack events for the "
        f"resource that failed"
    )
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cfn.describe_stacks(StackName=stack)["Stacks"][0].get("Outputs", [])}
    return {"stack": stack, "outputs": outs, "destroy": _delete}


def _resource_snapshot(ctx, stack: str) -> dict:
    """PAGINATED, and keyed rather than ordered: StackResourceSummaries' order is not a documented
    guarantee, so comparing lists would assert something AWS never promised."""
    rows: list[dict] = []
    for page in ctx.client("cloudformation").get_paginator("list_stack_resources").paginate(
            StackName=stack):
        rows.extend(page["StackResourceSummaries"])
    return {r["LogicalResourceId"]: (r["ResourceType"], r["PhysicalResourceId"],
                                     r["ResourceStatus"], r["LastUpdatedTimestamp"]) for r in rows}


def _queue_depth(ctx, url: str) -> int:
    attrs = ctx.client("sqs").get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"])


def _solve(ctx, stack: str) -> tuple[dict, tuple]:
    """Replay the fixed call sequence and return (the answer's fields, the ops it fired).

    Returned rather than asserted here, so the comparison against trajectory.OPS is a GRADED assert
    in run(): a helper-side assert cannot fail the check. The derivations stay live — the count and
    the answer resource are computed from the bytes read now.
    """
    cfn = ctx.client("cloudformation")
    fired: list[tuple[str, str]] = []

    def op(service: str, name: str) -> None:
        if (service, name) not in fired:
            fired.append((service, name))

    op("cloudformation", "DescribeStacks")
    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]

    op("cloudformation", "ListStackResources")
    rows: list[dict] = []
    for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack):
        rows.extend(page["StackResourceSummaries"])

    # The task's own derivation: count the rows, then project the interesting resource's physical id
    # out of the row whose ResourceType matches. Neither number is frozen.
    count = len(rows)
    queues = [r["PhysicalResourceId"] for r in rows if r["ResourceType"] == "AWS::SQS::Queue"]
    params = sorted(r["PhysicalResourceId"] for r in rows
                    if r["ResourceType"] == "AWS::SSM::Parameter")
    assert len(queues) == 1, f"the replay found {queues!r} queues in the stack, expected exactly one"
    assert len(params) == 2, f"the replay found {params!r} parameters, expected two"

    # Resolving the projected ids in their owning services is what makes them more than strings.
    op("sqs", "GetQueueAttributes")
    ctx.client("sqs").get_queue_attributes(QueueUrl=queues[0], AttributeNames=["QueueArn"])

    op("ssm", "GetParameter")
    ssm = ctx.client("ssm")
    answer_resource = next(
        (name for name in params
         if ssm.get_parameter(Name=name)["Parameter"]["Value"] == "sim2real-cfnres-lifecycle"), "")

    return {
        "status": status,
        "count": count,
        "answer_resource_id": answer_resource,
        "resource_types": sorted({r["ResourceType"] for r in rows}),
    }, tuple(fired)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
