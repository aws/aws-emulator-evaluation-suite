"""qualifier-condition-scopes-execution-and-alias-reads-denied-outside-it."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "qualifier-condition-scopes-execution-and-alias-reads-denied-outside-it"
GROUP = "permission-boundary"
SERVICES = ["stepfunctions"]

_DETAILS_TAIL = (r"\. Go to \S+authorization-details/(?P<id>[a-z0-9]+) for complete details, or call "
                 r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=id)")


def _flow(word: str) -> str:
    return json.dumps({"StartAt": "Mark", "States": {
        "Mark": {"Type": "Pass", "Result": {"word": word}, "End": True}}})


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _gone_ok(undo, *codes):
    """Teardown that treats only the given not-found codes as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _backoff(fn, codes: tuple[str, ...], what: str):
    """Call ``fn`` until it stops answering one of ``codes`` (a fresh role or policy propagating)."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 12))
    raise AssertionError(f"{what} never took effect")


def _role(ctx, iam, principal: dict) -> tuple[str, str]:
    role = ctx.unique_name("sim2real-sfnqread-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    return role, arn


def _finished(ctx, sfn, target: str) -> str:
    """Start one execution of ``target`` and return its ARN once it has succeeded."""
    arn = sfn.start_execution(stateMachineArn=target, input="{}")["executionArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: sfn.stop_execution(executionArn=a)
                            if sfn.describe_execution(executionArn=a)["status"] == "RUNNING" else None,
                            "ExecutionDoesNotExist"))
    deadline = time.monotonic() + 60.0
    while True:
        status = sfn.describe_execution(executionArn=arn)["status"]
        if status != "RUNNING":
            break
        assert time.monotonic() < deadline, "a Pass-only execution was still RUNNING after 60 s"
        time.sleep(1.0)
    assert status == "SUCCEEDED", f"a Pass-only execution ended {status!r}"
    return arn


def _listed(client, arn: str) -> set[str]:
    out, token = set(), None
    while True:
        page = client.list_executions(stateMachineArn=arn, **({"nextToken": token} if token else {}))
        out |= {e["executionArn"] for e in page["executions"]}
        token = page.get("nextToken")
        if not token:
            return out


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A states:StateMachineQualifier condition scopes ListExecutions, DescribeStateMachineAlias and
    ListStateMachineAliases: the listed version and alias are readable, the others are denied.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/auth-version-alias.html
    """
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    _, exec_arn = _role(ctx, iam, {"Service": "states.amazonaws.com"})
    name = ctx.unique_name("sim2real-sfnqread-")[:80]
    created = _backoff(lambda: sfn.create_state_machine(
        name=name, definition=_flow("blue"), roleArn=exec_arn, type="STANDARD", publish=True,
        tags=[{"key": "sim2real", "value": CHECK}]), ("AccessDeniedException",), "the execution role")
    sm_arn = created["stateMachineArn"]
    ctx.on_cleanup(_gone_ok(lambda a=sm_arn: sfn.delete_state_machine(stateMachineArn=a),
                            "StateMachineDoesNotExist"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:states:{re.escape(ctx.region)}:{ctx.account}:stateMachine:{re.escape(name)}",
        sm_arn), f"state machine ARN has an unexpected form: {sm_arn!r}"
    v1 = created["stateMachineVersionArn"]
    v2 = sfn.update_state_machine(stateMachineArn=sm_arn, definition=_flow("green"),
                                  publish=True)["stateMachineVersionArn"]
    assert (v1, v2) == (f"{sm_arn}:1", f"{sm_arn}:2"), f"published versions: {(v1, v2)!r}"

    alias = {}
    for label, version in (("blue", v1), ("green", v2)):
        a = sfn.create_state_machine_alias(
            name=label, routingConfiguration=[{"stateMachineVersionArn": version, "weight": 100}],
        )["stateMachineAliasArn"]
        ctx.on_cleanup(_gone_ok(lambda x=a: sfn.delete_state_machine_alias(stateMachineAliasArn=x),
                                "ResourceNotFound"))
        alias[label] = a
    ran_v1 = _finished(ctx, sfn, v1)
    ran_v2 = _finished(ctx, sfn, v2)

    caller, caller_arn = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["states:ListExecutions", "states:DescribeStateMachineAlias",
                   "states:ListStateMachineAliases"],
        "Resource": [sm_arn, f"{sm_arn}:*"],
        "Condition": {"ForAllValues:StringEquals": {"states:StateMachineQualifier": ["1", "blue"]}},
    }]}
    iam.put_role_policy(RoleName=caller, PolicyName="qualified-reads", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(lambda r=caller: iam.delete_role_policy(
        RoleName=r, PolicyName="qualified-reads"), "NoSuchEntity"))

    session = ctx.unique_name("sim2real-sfnqread-")[:64]
    assumed = _backoff(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=session),
                       ("AccessDenied",), "the caller role's trust policy")
    who = assumed["AssumedRoleUser"]["Arn"]
    assert who.endswith(f":assumed-role/{caller}/{session}"), f"assumed-role ARN has an unexpected form: {who!r}"
    keys = assumed["Credentials"]
    scoped = ctx.client("stepfunctions", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })

    # Positive controls on the listed qualifiers.
    deadline = time.monotonic() + 30.0
    while True:
        on_v1 = _backoff(lambda: _listed(scoped, v1),
                         ("AccessDeniedException", "UnrecognizedClientException"), "the caller's inline policy")
        if ran_v1 in on_v1 or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert on_v1 == {ran_v1}, f"ListExecutions on version 1 returned {len(on_v1)} execution(s), expected only its own"
    blue = scoped.describe_state_machine_alias(stateMachineAliasArn=alias["blue"])
    assert (blue["name"], [r["stateMachineVersionArn"] for r in blue["routingConfiguration"]]) == (
        "blue", [v1]), f"DescribeStateMachineAlias on the listed alias returned {blue!r}"
    pointing = {a["stateMachineAliasArn"] for a in
                scoped.list_state_machine_aliases(stateMachineArn=v1)["stateMachineAliases"]}
    assert pointing == {alias["blue"]}, f"aliases of version 1: {sorted(pointing)!r}"

    def assert_denied(got: tuple[str, str], action: str, resource: str) -> None:
        code, msg = got
        assert code == "AccessDeniedException", f"{action} outside the condition answered {got!r}"
        head = (f"User: {who} is not authorized to perform: states:{action} on resource: {resource} "
                f"because no identity-based policy allows the states:{action} action")
        # AWS may append a pointer to the request's authorization details, keyed by a per-request id.
        tail = msg[len(head):] if msg.startswith(head) else None
        assert tail == "" or (tail is not None and re.fullmatch(_DETAILS_TAIL, tail)), (
            f"{action} denial message was {msg!r}, expected it to begin {head!r}")

    assert_denied(_refusal(lambda: scoped.list_executions(stateMachineArn=v2)), "ListExecutions", sm_arn)
    assert_denied(_refusal(lambda: scoped.describe_state_machine_alias(stateMachineAliasArn=alias["green"])),
                  "DescribeStateMachineAlias", sm_arn)
    assert_denied(_refusal(lambda: scoped.list_state_machine_aliases(stateMachineArn=v2)),
                  "ListStateMachineAliases", sm_arn)

    # The unscoped caller still sees the version-2 execution the denied read would have listed.
    deadline = time.monotonic() + 30.0
    while True:
        on_v2 = _listed(sfn, v2)
        if ran_v2 in on_v2 or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert on_v2 == {ran_v2}, f"ListExecutions on version 2 returned {len(on_v2)} execution(s), expected its own"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
