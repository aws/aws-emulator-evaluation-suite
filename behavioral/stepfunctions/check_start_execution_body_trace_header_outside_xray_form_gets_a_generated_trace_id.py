"""start-execution-body-trace-header-outside-xray-form-gets-a-generated-trace-id."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-execution-body-trace-header-outside-xray-form-gets-a-generated-trace-id"
GROUP = "tracing"
SERVICES = ["stepfunctions"]

_XRAY_ROOT = re.compile(r"1-([0-9a-f]{8})-[0-9a-f]{24}")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx) -> str:
    """A permissionless role Step Functions may assume; the Pass machine calls no API."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-trform-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole should answer the role's own ARN, got {arn!r}"
    )
    return arn


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine and wait until it stops describing, before its role is deleted."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + 300
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the state machine still describes 300 s after its delete")
        time.sleep(2)


def _pass_machine(ctx, sfn, role_arn: str) -> str:
    """A one-Pass Standard machine; creation is retried while the fresh role propagates."""
    name = ctx.unique_name("sim2real-sfn-trform-")
    asl = {"StartAt": "Done", "States": {"Done": {"Type": "Pass", "End": True}}}
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(asl), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            # IAM offers no condition that says when states.amazonaws.com can assume a new role
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
            continue
        ctx.on_cleanup(_teardown(lambda a=arn: _remove_machine(sfn, a), "StateMachineDoesNotExist"))
        expected = rf"arn:aws[a-z-]*:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}"
        assert re.fullmatch(expected, arn), (
            f"CreateStateMachine should answer the machine's own ARN, got {arn!r}"
        )
        return arn
    raise AssertionError("unreachable")


def _run_with(sfn, machine: str, header: str) -> dict:
    """Start one run carrying ``header`` in the body and return its description once it ends."""
    started = sfn.start_execution(stateMachineArn=machine, input="{}", traceHeader=header)
    run_shape = re.escape(machine.replace(":stateMachine:", ":execution:", 1)) + ":" + _UUID
    assert ":stateMachine:" in machine and re.fullmatch(run_shape, started["executionArn"]), (
        f"an unnamed run should answer <machine execution arn>:<uuid>, got {started['executionArn']!r}"
    )
    deadline = time.monotonic() + 60
    while True:
        desc = sfn.describe_execution(executionArn=started["executionArn"])
        if desc["status"] != "RUNNING":
            assert desc["status"] == "SUCCEEDED", (
                f"a Pass-only run should succeed, it ended {desc['status']!r}"
            )
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("a Pass-only execution was still RUNNING after 60 s")
        time.sleep(1)


def _fields(header: str) -> dict:
    """The ``key=value`` fields of a recorded trace header."""
    return dict(part.split("=", 1) for part in header.split(";") if "=" in part)


def _generated_root(desc: dict, sent: str) -> str:
    """The run's recorded Root, held to a fresh X-Ray id minted at the run's own start."""
    recorded = desc.get("traceHeader", "")
    root = _fields(recorded).get("Root", "")
    match = _XRAY_ROOT.fullmatch(root)
    assert match, f"sent {sent!r}, the run recorded {recorded!r}: its Root is not an X-Ray trace id"
    minted_at = int(match.group(1), 16)
    started = desc["startDate"].timestamp()
    assert abs(minted_at - started) <= 300, (
        f"sent {sent!r}, the generated Root's epoch {minted_at} is not the run's start {started:.0f}"
    )
    assert _fields(recorded).get("Sampled") in ("0", "1"), (
        f"a generated trace header should carry a Sampled decision, got {recorded!r}"
    )
    return root


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A body traceHeader in Root=<X-Ray id>;Sampled= form is kept as the run's trace; any other
    value is accepted but the run gets a newly generated X-Ray trace id stamped at its start.
    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-xray-tracing.html
    """
    sfn = ctx.client("stepfunctions")
    machine = _pass_machine(ctx, sfn, _assumable_role(ctx))

    trace_id = f"1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]}"
    xray_form = f"Root={trace_id};Sampled=0"
    kept = _run_with(sfn, machine, xray_form)
    assert kept.get("traceHeader") == xray_form, (
        f"a traceHeader in X-Ray form should be kept as sent ({xray_form!r}), "
        f"the run recorded {kept.get('traceHeader')!r}"
    )

    free_form = "checkout-request-42"
    minted_free = _generated_root(_run_with(sfn, machine, free_form), free_form)

    placeholder = "Root=not enabled;Sampled=0"
    minted_placeholder = _generated_root(_run_with(sfn, machine, placeholder), placeholder)

    roots = {trace_id, minted_free, minted_placeholder}
    assert len(roots) == 3, (
        f"each run outside X-Ray form should get its own trace id, distinct from the kept one; "
        f"got {len(roots)} distinct Root value(s) over three runs"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
