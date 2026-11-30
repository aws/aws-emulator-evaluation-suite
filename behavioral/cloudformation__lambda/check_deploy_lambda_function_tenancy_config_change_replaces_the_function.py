"""deploy-lambda-function-tenancy-config-change-replaces-the-function."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-tenancy-config-change-replaces-the-function"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "logs"]

_STACK_WAIT_S = 420.0
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
# Each call reports what an earlier call in the same execution environment left in /tmp.
_SOURCE = (
    "import os\n"
    "MARK = '/tmp/last-caller'\n"
    "def handler(event, context):\n"
    "    prior = open(MARK).read() if os.path.exists(MARK) else None\n"
    "    with open(MARK, 'w') as fh:\n"
    "        fh.write(event['caller'])\n"
    "    return {'prior': prior}\n"
)


def _body(isolated: bool) -> str:
    """A CloudFormation-named function, with per-tenant isolation when ``isolated``."""
    fn = {
        "Runtime": "python3.13",
        "Handler": "index.handler",
        "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
        "Code": {"ZipFile": _SOURCE},
        "Tags": _LABEL,
    }
    if isolated:
        fn["TenancyConfig"] = {"TenantIsolationMode": "PER_TENANT"}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "ManagedPolicyArns": [{"Fn::Sub": (
                        "arn:${AWS::Partition}:iam::aws:policy/service-role/"
                        "AWSLambdaBasicExecutionRole"
                    )}],
                    "Tags": _LABEL,
                },
            },
            "Tenanted": {"Type": "AWS::Lambda::Function", "Properties": fn},
        },
    })


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """TenancyConfig is create-only: adding it is planned and executed as a replacement whose new
    function demands a TenantId and gives each tenant its own environment; the old one is deleted.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-function.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    stack_name = ctx.unique_name("sim2real-xsvc-tenancy-stk-")

    # function names are minted by CloudFormation; the reap registered first runs last
    minted: list[str] = []
    ctx.on_cleanup(lambda names=minted: [_purge_group(logs, f"/aws/lambda/{n}") for n in names])
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(False), Capabilities=["CAPABILITY_IAM"], Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    _must_end(cfn, _await(ctx, cfn, stack_id), "CREATE_COMPLETE")

    shared = _physical(cfn, stack_id, "Tenanted")
    minted.append(shared)
    cfg = lam.get_function_configuration(FunctionName=shared)
    assert "TenancyConfig" not in cfg, f"a function created without isolation reports {cfg['TenancyConfig']!r}"
    out = lam.invoke(FunctionName=shared, Payload=json.dumps({"caller": "anyone"}).encode())
    assert "FunctionError" not in out, f"the shared function failed: {out['Payload'].read()!r}"

    # the change set plans the TenancyConfig edit as a replacement
    plan = ctx.unique_name("sim2real-tenancy-plan-")
    cfn.create_change_set(
        StackName=stack_id, ChangeSetName=plan, ChangeSetType="UPDATE",
        TemplateBody=_body(True), Capabilities=["CAPABILITY_IAM"],
    )
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack_id, ChangeSetName=plan, WaiterConfig={"Delay": 2, "MaxAttempts": 90},
    )
    changes = [
        c["ResourceChange"]
        for c in cfn.describe_change_set(StackName=stack_id, ChangeSetName=plan)["Changes"]
    ]
    assert [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes] == [
        ("Tenanted", "Modify", "True")
    ], f"the planned changes were {[(c['LogicalResourceId'], c['Action'], c.get('Replacement')) for c in changes]!r}"
    why = [
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in changes[0]["Details"] if d["Target"]["Attribute"] == "Properties"
    ]
    assert why == [("TenancyConfig", "Always")], f"the replacement was attributed to {why!r}"

    cfn.execute_change_set(StackName=stack_id, ChangeSetName=plan)
    _must_end(cfn, _await(ctx, cfn, stack_id), "UPDATE_COMPLETE")

    isolated = _physical(cfn, stack_id, "Tenanted")
    minted.append(isolated)
    assert isolated != shared, "the stack still names the original function after a replacement"
    cfg = lam.get_function_configuration(FunctionName=isolated)
    assert cfg.get("TenancyConfig") == {"TenantIsolationMode": "PER_TENANT"}, (
        f"the replacement reports TenancyConfig {cfg.get('TenancyConfig')!r}"
    )

    # the replaced function is gone
    want = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{shared}",
    )
    gone = _refusal(lambda: lam.get_function(FunctionName=shared))
    assert gone == want, f"the replaced function answered {gone!r}, expected {want!r}"

    # an isolated function refuses an invoke that names no tenant
    refused = _refusal(lambda: lam.invoke(
        FunctionName=isolated, Payload=json.dumps({"caller": "nobody"}).encode(),
    ))
    assert refused == (
        "InvalidParameterValueException",
        "The invoked function is enabled with tenancy configuration. "
        "Add a valid tenant ID in your request and try again.",
    ), (
        f"an untenanted invoke answered {refused!r}"
    )

    # each tenant runs in its own environment: tenant B never sees what tenant A wrote to /tmp
    first_a = _tenant_call(lam, isolated, "tenant-alpha", "alpha")
    assert first_a == {"prior": None}, f"tenant-alpha's first call found {first_a!r} in /tmp"
    first_b = _tenant_call(lam, isolated, "tenant-bravo", "bravo")
    assert first_b == {"prior": None}, f"tenant-bravo's first call found {first_b!r} in /tmp"
    again_b = _tenant_call(lam, isolated, "tenant-bravo", "bravo")
    assert again_b["prior"] in (None, "bravo"), (
        f"tenant-bravo's second call found {again_b!r}, which only another tenant could have written"
    )


def _tenant_call(lam, fn_name: str, tenant: str, caller: str) -> dict:
    out = lam.invoke(
        FunctionName=fn_name, TenantId=tenant, Payload=json.dumps({"caller": caller}).encode(),
    )
    body = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the call for {tenant} failed with {body!r}"
    return body


def _physical(cfn, stack_id: str, logical: str) -> str:
    return cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _await(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until it leaves every *_IN_PROGRESS status."""
    left = ctx.time_left()
    budget = _STACK_WAIT_S if left is None else max(5.0, min(_STACK_WAIT_S, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(3)


def _must_end(cfn, stack: dict, want: str) -> None:
    if stack["StackStatus"] == want:
        return
    bad = [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack["StackId"])
        for e in page["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")
    ]
    raise AssertionError(f"stack ended {stack['StackStatus']!r}, expected {want!r}; failed: {bad!r}")


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; raises on any other end state."""
    try:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    if stack["StackStatus"].endswith("_IN_PROGRESS"):
        _await(ctx, cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    _must_end(cfn, _await(ctx, cfn, stack_id), "DELETE_COMPLETE")


def _purge_group(logs, name: str, *, clean_reads: int = 3, pause_s: float = 5.0,
                 budget_s: float = 150.0) -> None:
    """Delete ``name`` until it reads absent ``clean_reads`` times running; raises past the budget."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < clean_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(pause_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
