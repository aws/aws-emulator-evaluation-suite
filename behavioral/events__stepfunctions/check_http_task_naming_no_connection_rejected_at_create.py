"""http-task-naming-no-connection-rejected-at-create."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-task-naming-no-connection-rejected-at-create"
GROUP = "http-task-connection"
SERVICES = ["events", "stepfunctions"]

_STATE = "InvokeOrders"
_ENDPOINT = "https://example.com/orders"


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, unbounded when no runner budget applies."""
    left = ctx.time_left()
    return float("inf") if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _definition(parameters: dict) -> str:
    return json.dumps({
        "StartAt": _STATE,
        "States": {_STATE: {
            "Type": "Task", "Resource": "arn:aws:states:::http:invoke",
            "Parameters": parameters, "End": True,
        }},
    })


def _wait_gone(sfn, arn: str, ctx) -> None:
    """Delete a state machine; wait until it is gone, or DELETING with no execution RUNNING."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 20.0))
    while True:
        try:
            status = sfn.describe_state_machine(stateMachineArn=arn).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        running = sfn.list_executions(stateMachineArn=arn, statusFilter="RUNNING")["executions"]
        if status == "DELETING" and not running:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"state machine {status!r} with {len(running)} running execution(s)")
        time.sleep(2)


def _execution_role(ctx, iam, name: str) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_accepted(ctx, sfn, name: str, definition: str, role_arn: str) -> str:
    """CreateStateMachine, retrying only while a fresh role is not yet assumable."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    attempt = 0
    while True:
        attempt += 1
        try:
            return sfn.create_state_machine(
                name=name, definition=definition, roleArn=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if (exc.response["Error"]["Code"] != "AccessDeniedException"
                    or attempt >= 10 or time.monotonic() > deadline):
                raise
        time.sleep(min(2.0 * attempt, 8.0))


def _names_once_listed(ctx, sfn, expected: set[str]) -> set[str]:
    """ListStateMachines names, polled until every accepted ``expected`` name is listed."""
    deadline = time.monotonic() + max(15.0, min(60.0, _time_left(ctx) - 90.0))
    while True:
        pages = sfn.get_paginator("list_state_machines").paginate()
        names = {m["name"] for page in pages for m in page["stateMachines"]}
        if expected <= names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"accepted state machines never listed: {sorted(expected - names)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An HTTP Task naming no EventBridge connection at all is refused when the state machine is
    created, and validation reports the same two rules; the InvocationConfig form is accepted.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/call-https-apis.html
    """
    events = ctx.client("events")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")

    conn_name = ctx.unique_name("sim2real-xsvc-conn-")
    conn_arn = events.create_connection(
        Name=conn_name, AuthorizationType="API_KEY",
        AuthParameters={"ApiKeyAuthParameters": {
            "ApiKeyName": "x-order-token", "ApiKeyValue": ctx.unique_name("tok-")}},
    )["ConnectionArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_connection(Name=conn_name),
                             "ResourceNotFoundException"))
    role_arn = _execution_role(ctx, iam, ctx.unique_name("sim2real-xsvc-sfn-"))

    bare = {"ApiEndpoint": _ENDPOINT, "Method": "GET"}
    connected = dict(bare, InvocationConfig={"ConnectionArn": conn_arn})

    control_name = ctx.unique_name("sim2real-xsvc-ctl-")
    control_arn = _create_accepted(ctx, sfn, control_name, _definition(connected), role_arn)
    ctx.on_cleanup(_teardown(lambda: _wait_gone(sfn, control_arn, ctx), "StateMachineDoesNotExist"))
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=control_arn)["definition"])
    stored_params = stored["States"][_STATE]["Parameters"]
    assert stored_params.get("InvocationConfig") == {"ConnectionArn": conn_arn}, (
        f"the accepted definition must keep the connection it names; got {stored_params!r}"
    )

    refused_name = ctx.unique_name("sim2real-xsvc-bare-")
    where = f"/States/{_STATE}/Parameters"
    either = "The field must contain exactly one of 'InvocationConfig' or 'Authentication'"
    missing = "The field 'InvocationConfig.ConnectionArn' is required but was missing"
    got = _refusal(lambda: sfn.create_state_machine(
        name=refused_name, definition=_definition(bare), roleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    ))
    expected = ("InvalidDefinition", "Invalid State Machine Definition: "
                f"'SCHEMA_VALIDATION_FAILED: {either} at {where}, "
                f"SCHEMA_VALIDATION_FAILED: {missing} at {where}'")
    assert got == expected, f"an HTTP Task with no connection field: expected {expected!r}, got {got!r}"

    report = sfn.validate_state_machine_definition(definition=_definition(bare), type="STANDARD")
    assert report["result"] == "FAIL", f"validation of the bare task must FAIL, got {report['result']!r}"
    diagnostics = {(d["severity"], d["code"], d["message"], d.get("location"))
                   for d in report["diagnostics"]}
    want = {("ERROR", "SCHEMA_VALIDATION_FAILED", either, where),
            ("ERROR", "SCHEMA_VALIDATION_FAILED", missing, where)}
    assert diagnostics == want, f"validation diagnostics: expected {want!r}, got {diagnostics!r}"

    names = _names_once_listed(ctx, sfn, {control_name})
    assert refused_name not in names, "the refused HTTP Task definition left a state machine behind"

    retry_arn = _create_accepted(ctx, sfn, refused_name, _definition(connected), role_arn)
    ctx.on_cleanup(_teardown(lambda: _wait_gone(sfn, retry_arn, ctx), "StateMachineDoesNotExist"))
    retried = sfn.describe_state_machine(stateMachineArn=retry_arn)
    assert retried["name"] == refused_name and retried["status"] == "ACTIVE", (
        f"the same name with a connection must be ACTIVE; got {retried['name']!r} {retried['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
