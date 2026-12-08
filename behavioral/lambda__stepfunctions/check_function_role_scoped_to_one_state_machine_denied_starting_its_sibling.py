"""function-role-scoped-to-one-state-machine-denied-starting-its-sibling."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-role-scoped-to-one-state-machine-denied-starting-its-sibling"
GROUP = "function-starts-execution"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = '''
import json
import boto3
from botocore.exceptions import ClientError

sfn = boto3.client("stepfunctions")


def handler(event, context):
    try:
        started = sfn.start_execution(
            stateMachineArn=event["target"], name=event["label"],
            input=json.dumps({"label": event["label"]}),
        )
    except ClientError as err:
        return {"refused": err.response["Error"]["Code"], "detail": err.response["Error"]["Message"]}
    return {"started": started["executionArn"]}
'''

_PASS_MACHINE = json.dumps({
    "StartAt": "Echo",
    "States": {"Echo": {"Type": "Pass", "End": True}},
})


# The run-specific parts of a denial: the assumed-role session, the machine ARN, and the closing
# pointer's console link and per-request authorization id.
_SESSION = re.compile(r"arn:aws[\w-]*:sts::\d{12}:assumed-role/(?P<role>[\w+=,.@-]+)/(?P<session>[\w+=,.@-]+)")
_MACHINE = re.compile(r"arn:aws[\w-]*:states:[a-z0-9-]+:\d{12}:stateMachine:[\w-]+")
_LINK = re.compile(r"(?<=Go to )\S+(?= for complete details)")
_AUTH_ID = re.compile(r"(?<=authorization id: )\w+\Z")


def _shaped(message: str) -> str:
    """``message`` with each run-specific part replaced by a placeholder naming its kind."""
    for pattern, placeholder in ((_SESSION, "<session>"), (_MACHINE, "<state machine>"),
                                 (_LINK, "<link>"), (_AUTH_ID, "<authorization id>")):
        message = pattern.sub(placeholder, message)
    return message


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete ``name`` until two reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + 30
    clean = 0
    while clean < 2:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing; {clean} clean reads at the deadline")
            time.sleep(1)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _trusting_role(iam, name: str, principal: str) -> str:
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    return iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]


def _grant_start(iam, role: str, machines: list[str]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName="start-runs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution", "Resource": machines}],
    }))


def _machines_gone(sfn, arns: list[str], budget_s: float) -> None:
    """Wait until every deleted machine is gone, so their role outlives the deletions."""
    deadline = time.monotonic() + budget_s
    pending = list(arns)
    while pending:
        for arn in list(pending):
            try:
                sfn.describe_state_machine(stateMachineArn=arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "StateMachineDoesNotExist":
                    raise
                pending.remove(arn)
        if pending:
            if time.monotonic() > deadline:
                raise AssertionError(f"{len(pending)} state machine(s) still present {budget_s} s after delete")
            time.sleep(1)


def _machine(sfn, name: str, role_arn: str) -> str:
    """Create a Pass-only machine, retrying while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return sfn.create_state_machine(
                name=name, definition=_PASS_MACHINE, roleArn=role_arn, type="STANDARD",
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _starter(ctx, iam, lam, logs, machines: list[str]) -> tuple[str, str]:
    """A function whose role may start runs on ``machines`` and nothing else."""
    role = ctx.unique_name("sim2real-xsvc-fnr-")
    _trusting_role(iam, role, "lambda.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _grant_start(iam, role, machines)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="start-runs"),
                             "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-xsvc-starter-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="main.handler",
                Role=f"arn:aws:iam::{ctx.account}:role/{role}", Code={"ZipFile": _package()},
                Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn, role


def _ask(lam, fn: str, target: str, label: str) -> dict:
    resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"target": target, "label": label}))
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"the handler raised: {body[:300]!r}"
    return json.loads(body)


def _ask_until_started(lam, fn: str, target: str, label: str) -> dict:
    """Invoke until the start is allowed; an AccessDeniedException here is the grant propagating."""
    for attempt in range(10):
        answer = _ask(lam, fn, target, label)
        if answer.get("refused") != "AccessDeniedException":
            return answer
        time.sleep(min(2 ** attempt, 15))
    return answer


def _finished(sfn, execution_arn: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        desc = sfn.describe_execution(executionArn=execution_arn)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError("the started execution was still RUNNING after 90 s")
        time.sleep(1)


def _runs(sfn, machine: str) -> list[str]:
    pages = sfn.get_paginator("list_executions").paginate(stateMachineArn=machine)
    return sorted(e["name"] for page in pages for e in page["executions"])


def _runs_settle_to(sfn, machine: str, want: list[str]) -> list[str]:
    """Poll the listing until it equals ``want``, returning the last listing at the deadline."""
    deadline = time.monotonic() + 30
    while True:
        seen = _runs(sfn, machine)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A function whose role allows states:StartExecution on one state machine starts runs there
    but is refused AccessDeniedException on a sibling, which records no run; a twin granted both starts it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")

    machine_role = ctx.unique_name("sim2real-xsvc-smr-")
    machine_role_arn = _trusting_role(iam, machine_role, "states.amazonaws.com")
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=machine_role), "NoSuchEntity"))

    made: list[str] = []
    ctx.on_cleanup(lambda: _machines_gone(sfn, made, 40))
    granted = _machine(sfn, ctx.unique_name("sim2real-xsvc-granted-"), machine_role_arn)
    made.append(granted)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=granted),
                             "StateMachineDoesNotExist"))
    sibling = _machine(sfn, ctx.unique_name("sim2real-xsvc-sibling-"), machine_role_arn)
    made.append(sibling)
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=sibling),
                             "StateMachineDoesNotExist"))

    # Two starters made alike: one granted the first machine only, its twin granted both.
    fn, fn_role = _starter(ctx, iam, lam, logs, [granted])
    twin, _ = _starter(ctx, iam, lam, logs, [granted, sibling])

    # Positive control: the machine the grant names accepts a run the function starts.
    first = ctx.unique_name("run-granted-")
    answer = _ask_until_started(lam, fn, granted, first)
    assert set(answer) == {"started"}, f"starting the granted machine answered {answer.get('refused')!r}"
    done = _finished(sfn, answer["started"])
    assert done["status"] == "SUCCEEDED", f"the granted run ended {done['status']!r}"
    assert json.loads(done["output"]) == {"label": first}, f"the granted run output {done['output']!r}"

    # The one break: the same function, the sibling machine, outside its grant.
    blocked = ctx.unique_name("run-sibling-")
    refused = _ask(lam, fn, sibling, blocked)
    detail = refused.get("detail", "")
    got = (refused.get("refused"), _shaped(detail))
    expected = (
        "AccessDeniedException",
        "User: <session> is not authorized to perform: states:StartExecution on resource: "
        "<state machine> because no identity-based policy allows the states:StartExecution action. "
        "Go to <link> for complete details, or call the GetRequestAuthorizationDetails API "
        "with the following authorization id: <authorization id>",
    )
    assert got == expected, (
        f"the sibling start answered {got[0]!r} with {got[1]!r}, expected the identity-policy denial"
    )
    sessions = [(m.group("role"), m.group("session")) for m in _SESSION.finditer(detail)]
    assert sessions == [(fn_role, fn)], (
        f"the denial named {len(sessions)} session(s); expected one of the function's own role, "
        f"named after the function"
    )
    assert _MACHINE.findall(detail) == [sibling], "the denial did not name the sibling machine alone"
    auth_ids = _AUTH_ID.findall(detail)
    links = _LINK.findall(detail)
    assert len(auth_ids) == 1 and len(links) == 1 and links[0].endswith(
        f"/iam/home?region={ctx.region}#/authorization-details/{auth_ids[0]}"
    ), f"the denial's link does not name region {ctx.region} and its own authorization id"
    assert _runs(sfn, sibling) == [], "the refused start left a run on the sibling machine"
    listed = _runs_settle_to(sfn, granted, [first])
    assert listed == [first], f"the granted machine lists {len(listed)} run(s), expected the control alone"

    # The twin, whose grant names the sibling, makes the identical start and it runs.
    again = _ask_until_started(lam, twin, sibling, blocked)
    assert set(again) == {"started"}, f"the twin's sibling start answered {again.get('refused')!r}"
    done = _finished(sfn, again["started"])
    assert done["status"] == "SUCCEEDED", f"the sibling run ended {done['status']!r}"
    assert json.loads(done["output"]) == {"label": blocked}, f"the sibling run output {done['output']!r}"
    listed = _runs_settle_to(sfn, sibling, [blocked])
    assert listed == [blocked], f"the sibling machine lists {len(listed)} run(s), expected the twin's one"

    # Both machines are deleted here, where the wait for them to be gone has room.
    for arn in made:
        sfn.delete_state_machine(stateMachineArn=arn)
    _machines_gone(sfn, made, 300)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
