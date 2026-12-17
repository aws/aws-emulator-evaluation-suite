"""get-execution-history-denied-outside-the-granted-state-machine."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-execution-history-denied-outside-the-granted-state-machine"
GROUP = "resource-scoped-authorization"
SERVICES = ["iam", "stepfunctions"]

# IAM appends a per-request pointer to the authorization details; only the text before it is fixed.
_DETAILS_SUFFIX = re.compile(
    r"\. Go to \S+ for complete details, or call the GetRequestAuthorizationDetails API "
    r"with the following authorization id: [0-9a-z]+$"
)
# A Standard machine with closed executions stays DELETING for minutes.
_GONE_DEADLINE_S = 600.0


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        return exc.response["Error"]["Code"], _DETAILS_SUFFIX.sub("", message)
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _new_role(ctx, iam, prefix: str, trust: dict, policy: dict) -> str:
    """A role with one inline policy, returned by its ARN; both removals are registered as they are made."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[\w-]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of the form arn:<partition>:iam::<account>:role/<name>: {arn!r}"
    )
    iam.put_role_policy(RoleName=name, PolicyName="grant", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="grant"), "NoSuchEntity"))
    return arn


def _drop_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it no longer describes, before its role goes."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _GONE_DEADLINE_S
    while time.monotonic() < deadline:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"state machine still describes {_GONE_DEADLINE_S:.0f} s after its delete: {arn}")


def _machine(ctx, sfn, role_arn: str) -> str:
    """A Standard machine of three Pass states, so its history has several events to page through."""
    definition = {"StartAt": "Receive", "States": {
        "Receive": {"Type": "Pass", "Next": "Weigh"},
        "Weigh": {"Type": "Pass", "Result": 3, "ResultPath": "$.weight", "Next": "Ship"},
        "Ship": {"Type": "Pass", "End": True}}}
    name = ctx.unique_name("sim2real-xsvc-history-")
    for attempt in range(10):
        try:
            arn = sfn.create_state_machine(
                name=name, definition=json.dumps(definition), roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: _drop_machine(sfn, arn), "StateMachineDoesNotExist"))
    assert re.fullmatch(rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:stateMachine:{re.escape(name)}", arn), (
        f"CreateStateMachine returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:stateMachine:<name>: {arn!r}"
    )
    return arn


def _closed_execution(ctx, sfn, machine_arn: str) -> str:
    """Run the machine once and return the execution ARN after it leaves RUNNING."""
    run_name = ctx.unique_name("run-")
    arn = sfn.start_execution(stateMachineArn=machine_arn, name=run_name,
                              input=json.dumps({"ticket": 41}))["executionArn"]
    machine_name = machine_arn.rsplit(":", 1)[1]
    assert re.fullmatch(
        rf"arn:[\w-]+:states:{ctx.region}:{ctx.account}:execution:"
        rf"{re.escape(machine_name)}:{re.escape(run_name)}", arn), (
        f"StartExecution returned an ARN not of the form "
        f"arn:<partition>:states:<region>:<account>:execution:<machine>:<run>: {arn!r}"
    )
    deadline = time.monotonic() + 45.0
    while True:
        status = sfn.describe_execution(executionArn=arn)["status"]
        if status != "RUNNING":
            assert status == "SUCCEEDED", f"the Pass-only execution ended {status!r}"
            return arn
        if time.monotonic() > deadline:
            raise AssertionError(f"execution still {status!r} 45 s after it started")
        time.sleep(1)


def _as_role(ctx, role_arn: str, session: str):
    """(assumed-role ARN, a Step Functions client signing as the role)."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    keys = got["Credentials"]
    client = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return got["AssumedRoleUser"]["Arn"], client


def _paged_history(client, execution_arn: str) -> list[dict]:
    """Every history event, two to a page, following nextToken to the end."""
    events: list[dict] = []
    kwargs = {"executionArn": execution_arn, "maxResults": 2}
    for _ in range(50):
        page = client.get_execution_history(**kwargs)
        events.extend(page["events"])
        if not page.get("nextToken"):
            return events
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError(f"history of {execution_arn} still paging after 50 pages")


def _history_once_allowed(sfn_as_role, execution_arn: str, label: str) -> list[dict]:
    """The paged history as the role, waiting out the propagation of a fresh grant."""
    for attempt in range(10):
        try:
            return _paged_history(sfn_as_role, execution_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException":
                raise
            if attempt == 9:
                raise AssertionError(f"{label}: still refused after 10 attempts: {_refusal_text(exc)!r}") from exc
            time.sleep(min(2 ** attempt, 30))
    raise AssertionError("unreachable")


def _shape(events: list[dict]) -> list[tuple[int, str]]:
    """(id, type) of each event, the comparable part of a history."""
    return [(e["id"], e["type"]) for e in events]


def _refusal_text(exc: ClientError) -> str:
    """The refusal's message without its per-request suffix."""
    return _DETAILS_SUFFIX.sub("", exc.response["Error"].get("Message", ""))


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetExecutionHistory grant on one state machine's execution ARNs pages that execution's
    full history and refuses another machine's with AccessDeniedException, which a twin grant
    naming both machines reads in full.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/cw-logs.html
    """
    iam = ctx.client("iam")
    sfn = ctx.client("stepfunctions")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    sfn_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    sfn_policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"}]}
    machine_role_arn = _new_role(ctx, iam, "sim2real-xsvc-history-sfn-", sfn_trust, sfn_policy)

    granted = _machine(ctx, sfn, machine_role_arn)
    other = _machine(ctx, sfn, machine_role_arn)
    granted_run = _closed_execution(ctx, sfn, granted)
    other_run = _closed_execution(ctx, sfn, other)

    def executions_of(machine_arn: str) -> str:
        # Both machine ARNs were held to arn:<partition>:states:<region>:<account>:stateMachine:<name>.
        machine_name = machine_arn.rsplit(":", 1)[1]
        return f"arn:{partition}:states:{ctx.region}:{ctx.account}:execution:{machine_name}:*"

    def grant(*machines: str) -> dict:
        return {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "states:GetExecutionHistory",
            "Resource": [executions_of(m) for m in machines]}]}

    reader_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    reader_arn = _new_role(ctx, iam, "sim2real-xsvc-history-reader-", reader_trust, grant(granted))
    twin_arn = _new_role(ctx, iam, "sim2real-xsvc-history-twin-", reader_trust, grant(granted, other))
    caller_arn, sfn_as_role = _as_role(ctx, reader_arn, "history-reader")
    _, sfn_as_twin = _as_role(ctx, twin_arn, "history-twin")

    # Positive control: the role pages the granted execution's whole history, event for event
    # what the owner reads in one page, from ExecutionStarted to ExecutionSucceeded.
    owner_full = sfn.get_execution_history(executionArn=granted_run, maxResults=1000)["events"]
    paged = _history_once_allowed(sfn_as_role, granted_run, "the granted machine's execution")
    assert _shape(paged) == _shape(owner_full), (
        f"the role's paged history {_shape(paged)!r} differs from the owner's {_shape(owner_full)!r}"
    )
    assert [e["id"] for e in paged] == list(range(1, len(paged) + 1)), (
        f"history event ids are not 1..n: {[e['id'] for e in paged]!r}"
    )
    assert paged[0]["type"] == "ExecutionStarted" and paged[-1]["type"] == "ExecutionSucceeded", (
        f"the history runs from {paged[0]['type']!r} to {paged[-1]['type']!r}"
    )
    entered = [e["stateEnteredEventDetails"]["name"] for e in paged if e["type"] == "PassStateEntered"]
    assert entered == ["Receive", "Weigh", "Ship"], f"Pass states entered, in event order: {entered!r}"

    refused = _refusal(lambda: sfn_as_role.get_execution_history(executionArn=other_run))
    expected = (
        "AccessDeniedException",
        f"User: {caller_arn} is not authorized to perform: states:GetExecutionHistory on resource: "
        f"{other_run} because no identity-based policy allows the states:GetExecutionHistory action",
    )
    assert refused == expected, f"reading the other machine's history gave {refused!r}, expected {expected!r}"
    owner_other = sfn.get_execution_history(executionArn=other_run, maxResults=1000)["events"]
    assert owner_other and owner_other[-1]["type"] == "ExecutionSucceeded", (
        f"the refused execution's history, read by its owner, ends {_shape(owner_other)[-1:]!r}"
    )

    # The twin role differs only in also naming the other machine: it reads that same execution's
    # whole history, so the refusal above is the grant's scope and nothing else.
    twin_paged = _history_once_allowed(sfn_as_twin, other_run, "the twin role on the other machine's execution")
    assert _shape(twin_paged) == _shape(owner_other), (
        f"the twin role's history {_shape(twin_paged)!r} differs from the owner's {_shape(owner_other)!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
