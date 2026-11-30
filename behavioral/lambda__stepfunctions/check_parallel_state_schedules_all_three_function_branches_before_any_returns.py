"""parallel-state-schedules-all-three-function-branches-before-any-returns."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-state-schedules-all-three-function-branches-before-any-returns"
GROUP = "parallel-branches"
SERVICES = ["lambda", "stepfunctions"]

# Each function holds for a few seconds so a run that served the branches one at a time
# would show a branch returning before a later branch was scheduled.
_HANDLER = '''
import time


def handler(event, context):
    time.sleep(4)
    return {"branch": event["branch"], "ticket": event["ticket"]}
'''

_BRANCHES = ("north", "east", "south")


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


def _reap_log_groups(logs, names: list) -> None:
    """Delete every group in ``names`` until three consecutive rounds find none, else raise."""
    deadline = time.monotonic() + 40
    absent = 0
    while absent < 3:
        present = [
            n for n in names
            if any(g["logGroupName"] == n
                   for g in logs.describe_log_groups(logGroupNamePrefix=n)["logGroups"])
        ]
        if present:
            absent = 0
            for n in present:
                try:
                    logs.delete_log_group(logGroupName=n)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups {present!r} kept reappearing after deletes")
            time.sleep(3)


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _branch(label: str, fn_arn: str) -> dict:
    return {
        "StartAt": f"Call-{label}",
        "States": {f"Call-{label}": {
            "Type": "Task",
            "Resource": "arn:aws:states:::lambda:invoke",
            "Parameters": {"FunctionName": fn_arn,
                           "Payload": {"branch": label, "ticket.$": "$.ticket"}},
            "ResultSelector": {"branch.$": "$.Payload.branch", "ticket.$": "$.Payload.ticket"},
            "End": True,
        }},
    }


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Parallel state starts its three Lambda branches together: every branch's function is
    scheduled before any of them returns, and the output lists the results in branch order.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    fns = {label: ctx.unique_name(f"sim2real-xsvc-{label}-") for label in _BRANCHES}
    planned = {label: f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
               for label, name in fns.items()}

    # The machine role and its grant come first so the grant is in effect by the run.
    machine_role = ctx.unique_name("sim2real-xsvc-sfnr-")
    iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, machine_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=machine_role, PolicyName="invoke-three-functions",
                        PolicyDocument=json.dumps({
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                                           "Resource": sorted(planned.values())}],
                        }))
    machine_role_arn = iam.get_role(RoleName=machine_role)["Role"]["Arn"]

    fn_role = ctx.unique_name("sim2real-xsvc-fnr-")
    iam.create_role(RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), "NoSuchEntity"))
    fn_role_arn = iam.get_role(RoleName=fn_role)["Role"]["Arn"]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    code = buf.getvalue()
    ctx.on_cleanup(lambda: _reap_log_groups(logs, [f"/aws/lambda/{n}" for n in fns.values()]))
    for label in _BRANCHES:
        name = fns[label]
        arn = None
        for attempt in range(10):
            try:
                arn = lam.create_function(
                    FunctionName=name, Runtime="python3.13", Handler="app.handler",
                    Role=fn_role_arn, Code={"ZipFile": code}, Timeout=20,
                    Tags={"sim2real": CHECK},
                )["FunctionArn"]
                break
            except ClientError as exc:
                # The execution role propagates to Lambda after create_role returns.
                if (exc.response["Error"]["Code"] != "InvalidParameterValueException"
                        or attempt == 9):
                    raise
                time.sleep(min(2 ** attempt, 15))
        ctx.on_cleanup(_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                                 "ResourceNotFoundException"))
        assert arn == planned[label], f"function {label!r} has an unexpected ARN shape: {arn!r}"
    for name in fns.values():
        lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                                  WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    definition = {
        "StartAt": "FanOut",
        "States": {"FanOut": {
            "Type": "Parallel",
            "Branches": [_branch(label, planned[label]) for label in _BRANCHES],
            "End": True,
        }},
    }
    machine = ctx.unique_name("sim2real-xsvc-sm-")
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, definition=json.dumps(definition), roleArn=machine_role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                             "StateMachineDoesNotExist"))

    # fixed-wait: no API reports when a new inline grant takes effect, and a run started
    # before it does would fail inside the integration rather than be refused.
    time.sleep(20)
    ticket = str(uuid.uuid4())
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps({"ticket": ticket}))["executionArn"]
    desc = None
    for _ in range(50):
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"the fan-out run ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == [{"branch": b, "ticket": ticket} for b in _BRANCHES], (
        f"the Parallel output {desc['output']!r} is not the three results in branch order"
    )

    events = [
        e
        for page in sfn.get_paginator("get_execution_history").paginate(executionArn=exec_arn)
        for e in page["events"]
    ]
    scheduled = {}
    for e in events:
        if e["type"] == "TaskScheduled":
            fn_arn = json.loads(e["taskScheduledEventDetails"]["parameters"])["FunctionName"]
            scheduled[fn_arn] = e["id"]
    returned = [e["id"] for e in events if e["type"] == "TaskSucceeded"]
    assert sorted(scheduled) == sorted(planned.values()), (
        f"the run scheduled {len(scheduled)} distinct function(s), expected the 3 branch functions"
    )
    assert len(returned) == 3, f"the run recorded {len(returned)} TaskSucceeded event(s), not 3"
    assert max(scheduled.values()) < min(returned), (
        f"a branch returned (event {min(returned)}) before every branch was scheduled "
        f"(scheduled event ids {sorted(scheduled.values())!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
