"""deploy-macro-processes-a-snippet-then-the-whole-template-into-function-environment."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-macro-processes-a-snippet-then-the-whole-template-into-function-environment"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TERMINAL_CREATE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}

# One macro, two scopes: a fragment with Resources is the whole template; anything else is the
# map of siblings around an Fn::Transform call.
_MACRO_CODE = """def handler(event, context):
    fragment = event["fragment"]
    if "Resources" in fragment:
        env = fragment["Resources"]["Probe"]["Properties"]["Environment"]["Variables"]
        env["WHOLE_KEYS"] = "|".join(sorted(fragment))
        env["SNIPPET_FIRST"] = "yes" if "SNIPPET_KEYS" in env else "no"
        out = fragment
    else:
        out = {key: value[::-1] for key, value in fragment.items()}
        out["SNIPPET_KEYS"] = "|".join(sorted(fragment))
        out["MARK"] = event["params"]["Mark"]
    return {"requestId": event["requestId"], "status": "success", "fragment": out}
"""

_PROBE_CODE = "def handler(event, context):\n    return None\n"


def _role() -> dict:
    # No permissions: the functions call nothing and write no logs.
    return {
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
        },
    }


def _registration(macro: str, fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": _role(),
            "MacroFunction": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Timeout": 30,
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _MACRO_CODE},
                },
            },
            "Macro": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro, "FunctionName": {"Fn::GetAtt": ["MacroFunction", "Arn"]}},
            },
        },
        "Outputs": {"RoleArn": {"Value": {"Fn::GetAtt": ["ExecRole", "Arn"]}}},
    })


def _consumer(macro: str, probe_name: str, alpha: str, beta: str, mark: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Transform": [macro],
        "Parameters": {"ExecRoleArn": {"Type": "String"}},
        "Resources": {
            "Probe": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": probe_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Ref": "ExecRoleArn"},
                    "Code": {"ZipFile": _PROBE_CODE},
                    "Environment": {
                        "Variables": {
                            "ALPHA": alpha,
                            "BETA": beta,
                            "Fn::Transform": {"Name": macro, "Parameters": {"Mark": mark}},
                        },
                    },
                },
            },
        },
    })


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _wait_status(ctx, cfn, stack_id: str, terminal: set[str]) -> str:
    """Poll the stack until it reaches one of ``terminal``, bounded by the check's time left."""
    left = ctx.time_left()
    budget_s = max(60.0, (left if left is not None else 900.0) - 30.0)
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _failure_reasons(cfn, stack_id: str) -> list[str]:
    events = cfn.describe_stack_events(StackName=stack_id)["StackEvents"]
    return [f"{e['LogicalResourceId']}: {e.get('ResourceStatusReason')}" for e in events
            if e["ResourceStatus"].endswith("FAILED")][:5]


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _wait_status(ctx, cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}: {_failure_reasons(cfn, stack_id)!r}")


def _create_stack(ctx, cfn, name: str, body: str, capabilities: list[str],
                  parameters: dict[str, str] | None = None) -> str:
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=body,
        Capabilities=capabilities,
        Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in (parameters or {}).items()],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(ctx, cfn, sid))
    status = _wait_status(ctx, cfn, stack_id, _TERMINAL_CREATE)
    assert status == "CREATE_COMPLETE", (
        f"stack {name} ended {status!r}, expected CREATE_COMPLETE: {_failure_reasons(cfn, stack_id)!r}"
    )
    return stack_id


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:data")
def run(ctx) -> None:
    """A macro called through Fn::Transform receives only the sibling map and its returned map
    replaces it; the same macro in the Transform section then receives the whole template, less
    that section, with the snippet already processed.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-author.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    macro = ctx.unique_name("sim2realscope")
    macro_fn = ctx.unique_name("sim2real-xsvc-scopefn-")
    probe_fn = ctx.unique_name("sim2real-xsvc-scopeprobe-")
    alpha, beta, mark = ctx.unique_name("a"), ctx.unique_name("b"), ctx.unique_name("m")
    for fn_name in (macro_fn, probe_fn):
        ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    reg_id = _create_stack(ctx, cfn, ctx.unique_name("sim2real-xsvc-scopereg-"),
                           _registration(macro, macro_fn), ["CAPABILITY_IAM"])
    role_arn = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=reg_id)["Stacks"][0]["Outputs"]
    }["RoleArn"]

    _create_stack(ctx, cfn, ctx.unique_name("sim2real-xsvc-scopeuse-"),
                  _consumer(macro, probe_fn, alpha, beta, mark), ["CAPABILITY_AUTO_EXPAND"],
                  {"ExecRoleArn": role_arn})

    env = lam.get_function_configuration(FunctionName=probe_fn)["Environment"]["Variables"]
    expected = {
        "ALPHA": alpha[::-1],
        "BETA": beta[::-1],
        "SNIPPET_KEYS": "ALPHA|BETA",
        "MARK": mark,
        "WHOLE_KEYS": "AWSTemplateFormatVersion|Parameters|Resources",
        "SNIPPET_FIRST": "yes",
    }
    assert env == expected, f"function environment was {env!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
