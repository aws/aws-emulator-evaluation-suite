"""function-started-execution-carries-the-handler-input-to-completion."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-started-execution-carries-the-handler-input-to-completion"
GROUP = "lambda-starts-execution"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = '''
import json
import boto3
from botocore.exceptions import ClientError


def handler(event, context):
    client = boto3.client("stepfunctions")
    try:
        out = client.start_execution(
            stateMachineArn=event["machine"],
            name=event["run"],
            input=json.dumps({"ticket": event["ticket"], "via": "function"}),
        )
    except ClientError as exc:
        return {"code": exc.response["Error"]["Code"]}
    return {"executionArn": out["executionArn"]}
'''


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


def _reap_log_group(logs, name: str) -> None:
    """Delete ``name`` until three consecutive reads find it absent, else raise."""
    deadline = time.monotonic() + 40
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing after deletes")
            time.sleep(3)


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A Lambda function calling StartExecution with its own role starts a run of the state
    machine that receives exactly the input the handler built and completes with its output.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    machine_role = ctx.unique_name("sim2real-xsvc-sfnr-")
    iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, machine_role), "NoSuchEntity"))
    machine_role_arn = iam.get_role(RoleName=machine_role)["Role"]["Arn"]

    machine = ctx.unique_name("sim2real-xsvc-sm-")
    definition = {
        "StartAt": "Stamp",
        "States": {"Stamp": {
            "Type": "Pass",
            "Parameters": {"received.$": "$.ticket", "sender.$": "$.via",
                           "run.$": "$$.Execution.Name"},
            "End": True,
        }},
    }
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

    fn_role = ctx.unique_name("sim2real-xsvc-fnr-")
    iam.create_role(RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=fn_role, PolicyName="start-one-machine", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "states:StartExecution",
                       "Resource": machine_arn}],
    }))
    fn_role_arn = iam.get_role(RoleName=fn_role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-xsvc-starter-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=fn_role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # The execution role propagates to Lambda after create_role returns.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    ticket = str(uuid.uuid4())
    run_name = f"run-{ticket[:8]}"
    event = {"machine": machine_arn, "run": run_name, "ticket": ticket}
    answer = None
    for attempt in range(10):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps(event).encode())
        assert "FunctionError" not in resp, f"the handler errored: {resp['Payload'].read()!r}"
        answer = json.loads(resp["Payload"].read())
        # The function's inline policy becomes effective after put_role_policy returns.
        if answer.get("code") != "AccessDeniedException":
            break
        time.sleep(min(2 ** attempt, 15))
    expected_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:execution:{machine}:{run_name}"
    assert answer == {"executionArn": expected_arn}, (
        f"the handler's StartExecution answered {answer!r}, expected an execution ARN of the "
        f"machine named {run_name!r}"
    )

    desc = None
    for _ in range(50):
        desc = sfn.describe_execution(executionArn=expected_arn)
        if desc["status"] != "RUNNING":
            break
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", f"the started run ended {desc['status']!r}"
    assert json.loads(desc["input"]) == {"ticket": ticket, "via": "function"}, (
        f"the run received input {desc['input']!r}, not the document the handler built"
    )
    assert json.loads(desc["output"]) == {"received": ticket, "sender": "function",
                                          "run": run_name}, (
        f"the run produced {desc['output']!r}"
    )

    listed: list = []
    for _ in range(10):
        # The listing may show a new run after DescribeExecution already does.
        listed = [
            e["name"]
            for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=machine_arn)
            for e in page["executions"]
        ]
        if listed:
            break
        time.sleep(2)
    assert listed == [run_name], (
        f"the machine lists runs {listed!r}; the one invoke should have started exactly one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
