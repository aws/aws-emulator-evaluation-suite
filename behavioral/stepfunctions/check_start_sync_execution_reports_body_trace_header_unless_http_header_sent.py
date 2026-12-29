"""start-sync-execution-reports-body-trace-header-unless-http-header-sent."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-sync-execution-reports-body-trace-header-unless-http-header-sent"
GROUP = "executions"
SERVICES = ["stepfunctions"]

_ASSUME_BY_STATES = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_MIRROR = json.dumps({
    "StartAt": "Mirror",
    "States": {"Mirror": {"Type": "Pass", "Parameters": {"seen.$": "$"}, "End": True}},
})


def _teardown(undo, *gone_codes: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _remove_machine(sfn, arn: str) -> None:
    """Delete the machine, then read until it reads DELETING or is gone; no run of it is still going."""
    try:
        sfn.delete_state_machine(stateMachineArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
            raise
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if status == "DELETING":
            return
        time.sleep(2)
    raise AssertionError("express state machine neither DELETING nor gone 40 s after DeleteStateMachine")


def _express_machine(sfn, name: str, role_arn: str) -> str:
    """CreateStateMachine (EXPRESS), retried while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=_MIRROR, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _arn(ctx, resource: str) -> str:
    """The pattern of a Step Functions ARN in this Region and account for ``resource``."""
    return rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{re.escape(ctx.account)}:{re.escape(resource)}"


def _trace_id() -> str:
    """A well-formed X-Ray root: version 1, the current epoch second in hex, 96 random bits."""
    return f"1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]}"


def _sync_run(sfn, machine_arn: str, payload: dict, body_header: str, http_header: str | None):
    """StartSyncExecution with ``body_header`` in the body and, if given, an X-Amzn-Trace-Id header."""

    def add_header(request, **_):
        request.headers["X-Amzn-Trace-Id"] = http_header

    event = "before-sign.sfn.StartSyncExecution"
    if http_header is not None:
        sfn.meta.events.register(event, add_header)
    try:
        return sfn.start_sync_execution(
            stateMachineArn=machine_arn, input=json.dumps(payload), traceHeader=body_header,
        )
    finally:
        if http_header is not None:
            sfn.meta.events.unregister(event, add_header)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartSyncExecution takes the X-Ray trace header from the request body and reports it back in
    traceHeader; when an X-Amzn-Trace-Id HTTP header is also sent, the HTTP header is the one used.
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")

    role_name = ctx.unique_name("sim2real-trc-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_ASSUME_BY_STATES,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))

    machine_name = ctx.unique_name("sim2real-trc-sm-")
    machine_arn = _express_machine(sfn, machine_name, role_arn)
    ctx.on_cleanup(lambda a=machine_arn: _remove_machine(sfn, a))
    assert re.fullmatch(_arn(ctx, f"stateMachine:{machine_name}"), machine_arn), (
        f"CreateStateMachine returned stateMachineArn {machine_arn!r}"
    )

    reported = []
    for step in ("first", "second"):
        sent = f"Root={_trace_id()};Sampled=0"
        result = _sync_run(sfn, machine_arn, {"step": step}, sent, None)
        assert result["status"] == "SUCCEEDED", f"the {step} sync run ended {result['status']!r}"
        assert json.loads(result["output"]) == {"seen": {"step": step}}, (
            f"the {step} sync run produced {result['output']!r}"
        )
        assert result.get("traceHeader") == sent, (
            f"the {step} sync run reported traceHeader {result.get('traceHeader')!r}, "
            f"expected the body value {sent!r}"
        )
        reported.append(result["traceHeader"])
    assert reported[0] != reported[1], "two sync runs with distinct body headers reported one header"

    body_value = f"Root={_trace_id()};Sampled=0"
    http_value = f"Root={_trace_id()};Sampled=0"
    both = _sync_run(sfn, machine_arn, {"step": "both"}, body_value, http_value)
    assert both["status"] == "SUCCEEDED", f"the run with both headers ended {both['status']!r}"
    assert json.loads(both["output"]) == {"seen": {"step": "both"}}, (
        f"the run with both headers produced {both['output']!r}"
    )
    assert both.get("traceHeader") == http_value, (
        f"with a body and an HTTP trace header the run reported {both.get('traceHeader')!r}; "
        f"the HTTP header {http_value!r} is preferred over the body {body_value!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
