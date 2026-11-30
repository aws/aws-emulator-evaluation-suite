"""deploy-macro-returned-fragment-replaces-the-deployed-function-configuration."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-returned-fragment-replaces-the-deployed-function-configuration"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": "macro-fragment-replace"}

# The macro sets Worker's MARK to the reversed Token parameter and drops the Doomed resource.
_MACRO_SOURCE = '''
def handler(event, context):
    fragment = event["fragment"]
    token = event["templateParameterValues"]["Token"]
    resources = fragment["Resources"]
    resources.pop("Doomed", None)
    worker = resources["Worker"]["Properties"]
    worker["Environment"] = {"Variables": {"MARK": token[::-1]}}
    return {"requestId": event["requestId"], "status": "success", "fragment": fragment}
'''

_WORKER_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'mark': os.environ.get('MARK')}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete ``name`` until ``reads`` consecutive reads find it gone, else raise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _deadline(ctx, want_s: float, floor_s: float = 30.0) -> float:
    """A monotonic deadline of ``want_s`` capped by the runner's remaining budget, never below a floor."""
    left = ctx.time_left()
    span = want_s if left is None else max(floor_s, min(want_s, left - 20.0))
    return time.monotonic() + span


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _stack_gone(cfn, stack_id: str, until: float) -> None:
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > until:
            raise AssertionError(f"stack {stack_id!r} did not delete; last status {status!r}")
        time.sleep(2)


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    _stack_gone(cfn, stack_id, _deadline(ctx, 240.0, floor_s=20.0))


def _stack_settles(ctx, cfn, stack_id: str) -> str:
    until = _deadline(ctx, 300.0)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > until:
            raise AssertionError(f"stack {stack_id!r} still {status!r} at the deadline")
        time.sleep(2)


def _change_set_settles(ctx, cfn, cs_arn: str) -> dict:
    until = _deadline(ctx, 240.0)
    while True:
        desc = cfn.describe_change_set(ChangeSetName=cs_arn)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > until:
            raise AssertionError(f"change set still {desc['Status']!r} at the deadline")
        time.sleep(2)


def _as_dict(body) -> dict:
    return body if isinstance(body, dict) else json.loads(body)


def _macro(ctx) -> tuple[str, object, str]:
    """Register a macro backed by a new function; returns its name, the CloudFormation client and
    the function's role, which trusts Lambda and grants nothing."""
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    cfn = ctx.client("cloudformation")

    role_name = ctx.unique_name("sim2real-xsvc-macro-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-macro-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    code = _zip(_MACRO_SOURCE)
    until = _deadline(ctx, 90.0)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Handler="index.handler",
                Role=role_arn, Code={"ZipFile": code}, Timeout=30,
                Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or (
                attempt == 9 or time.monotonic() > until
            ):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    lam.add_permission(
        FunctionName=fn_name, StatementId="cloudformation-macro",
        Action="lambda:InvokeFunction", Principal="cloudformation.amazonaws.com",
        SourceAccount=ctx.account,
    )

    macro_name = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("sim2realxsvcmacro"))
    registration = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro_name, "FunctionName": fn_arn},
            }
        },
    }
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-macro-reg-"),
        TemplateBody=json.dumps(registration), Tags=[_TAG],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, stack_id))
    status = _stack_settles(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the macro registration stack ended {status!r}"
    return macro_name, cfn, role_arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CloudFormation deploys the fragment a macro returns in place of the template it passed:
    the function runs with the macro's environment value and a resource the macro dropped is absent.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    macro_name, cfn, role_arn = _macro(ctx)
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    token = "tok-" + ctx.unique_name("t")[-10:]
    worker_name = ctx.unique_name("sim2real-xsvc-macro-worker-")
    consumer = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": [macro_name],
        "Parameters": {"Token": {"Type": "String"}, "WorkerRole": {"Type": "String"}},
        "Resources": {
            "Worker": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": worker_name,
                    "Runtime": "python3.12",
                    "Handler": "index.handler",
                    "Role": {"Ref": "WorkerRole"},
                    "Code": {"ZipFile": _WORKER_SOURCE},
                    "Environment": {"Variables": {"MARK": "declared"}},
                    "Tags": [_TAG],
                },
            },
            "Doomed": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        },
    }
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{worker_name}"))
    created = cfn.create_change_set(
        StackName=ctx.unique_name("sim2real-xsvc-macro-use-"), ChangeSetName="deploy",
        ChangeSetType="CREATE", TemplateBody=json.dumps(consumer),
        Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=[_TAG],
        Parameters=[{"ParameterKey": "Token", "ParameterValue": token},
                    {"ParameterKey": "WorkerRole", "ParameterValue": role_arn}],
    )
    stack_id = created["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, stack_id))
    desc = _change_set_settles(ctx, cfn, created["Id"])
    assert desc["Status"] == "CREATE_COMPLETE", (
        f"the change set over the macro ended {desc['Status']!r}: {desc.get('StatusReason')!r}"
    )
    cfn.execute_change_set(ChangeSetName=created["Id"])
    status = _stack_settles(ctx, cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack built from the macro's fragment ended {status!r}"

    pages = cfn.get_paginator("list_stack_resources").paginate(StackName=stack_id)
    deployed = {r["LogicalResourceId"]: r for p in pages for r in p["StackResourceSummaries"]}
    assert set(deployed) == {"Worker"}, (
        f"the stack should hold only what the macro returned; it holds {sorted(deployed)!r}"
    )
    assert deployed["Worker"]["PhysicalResourceId"] == worker_name, (
        f"Worker's physical id is not the declared FunctionName {worker_name!r}"
    )

    expected = token[::-1]
    config = lam.get_function_configuration(FunctionName=worker_name)
    env = (config.get("Environment") or {}).get("Variables") or {}
    assert env == {"MARK": expected}, (
        f"the function's environment is {env!r}; the macro set MARK to {expected!r}"
    )
    answer = lam.invoke(FunctionName=worker_name, Payload=b"{}")
    assert "FunctionError" not in answer, f"the worker failed: {answer['Payload'].read()!r}"
    got = json.loads(answer["Payload"].read())
    assert got == {"mark": expected}, f"the worker answered {got!r}, expected MARK {expected!r}"

    original = _as_dict(cfn.get_template(StackName=stack_id, TemplateStage="Original")["TemplateBody"])
    as_written = original["Resources"]
    assert "Doomed" in as_written and (
        as_written["Worker"]["Properties"]["Environment"]["Variables"]["MARK"] == "declared"
    ), f"the original template should stay as submitted; its resources were {as_written!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
