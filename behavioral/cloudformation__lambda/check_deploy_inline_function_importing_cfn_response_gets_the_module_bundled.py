"""deploy-inline-function-importing-cfn-response-gets-the-module-bundled."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-inline-function-importing-cfn-response-gets-the-module-bundled"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TERMINAL_CREATE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}

# Each handler reports every file under its task root, so the package CloudFormation built is
# read from inside the running function.
_PY_WITH_MODULE = """import os
import cfnresponse


def _files():
    root = os.environ["LAMBDA_TASK_ROOT"]
    found = []
    for here, _dirs, names in os.walk(root):
        for n in names:
            found.append(os.path.relpath(os.path.join(here, n), root))
    return sorted(found)


def handler(event, context):
    if "RequestType" in event:
        token = event["ResourceProperties"]["Token"]
        cfnresponse.send(event, context, cfnresponse.SUCCESS, {"Reversed": token[::-1]}, "fixed-id")
        return None
    return {"files": _files(), "constants": [cfnresponse.SUCCESS, cfnresponse.FAILED]}
"""

_PY_WITHOUT_MODULE = """import os


def handler(event, context):
    root = os.environ["LAMBDA_TASK_ROOT"]
    found = []
    for here, _dirs, names in os.walk(root):
        for n in names:
            found.append(os.path.relpath(os.path.join(here, n), root))
    return {"files": sorted(found)}
"""

_NODE_WITH_MODULE = """const response = require('cfn-response');
const fs = require('fs');
const path = require('path');

function walk(root, dir, found) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) { walk(root, full, found); } else { found.push(path.relative(root, full)); }
  }
  return found;
}

exports.handler = async () => {
  const root = process.env.LAMBDA_TASK_ROOT;
  return { files: walk(root, root, []).sort(), constants: [response.SUCCESS, response.FAILED] };
};
"""


def _template(token: str, names: dict[str, str]) -> str:
    def fn(logical: str, runtime: str, code: str) -> dict:
        return {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": names[logical],
                "Runtime": runtime,
                "Handler": "index.handler",
                "Timeout": 30,
                "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                "Code": {"ZipFile": code},
            },
        }

    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            # No permissions: the functions call nothing and write no logs.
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
                },
            },
            "PyWithModule": fn("PyWithModule", "python3.13", _PY_WITH_MODULE),
            "PyWithoutModule": fn("PyWithoutModule", "python3.13", _PY_WITHOUT_MODULE),
            "NodeWithModule": fn("NodeWithModule", "nodejs22.x", _NODE_WITH_MODULE),
            "Responder": {
                "Type": "Custom::Responder",
                "Properties": {
                    "ServiceToken": {"Fn::GetAtt": ["PyWithModule", "Arn"]},
                    "ServiceTimeout": "120",
                    "Token": token,
                },
            },
        },
        "Outputs": {
            "Reversed": {"Value": {"Fn::GetAtt": ["Responder", "Reversed"]}},
        },
    }
    return json.dumps(body)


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


def _invoke(lam, name: str) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    payload = resp["Payload"].read()
    assert "FunctionError" not in resp, (
        f"{name} raised {resp.get('FunctionError')!r}: {payload[:300]!r}"
    )
    return json.loads(payload)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api", "plane:data")
def run(ctx) -> None:
    """An inline ZipFile function that loads cfn-response by name gets the module packaged beside
    index (Python and Node.js) and can answer a custom resource with it; one that never names it
    gets index alone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    stack_name = ctx.unique_name("sim2real-xsvc-cfnresp-")
    token = ctx.unique_name("tok")
    names = {
        logical: ctx.unique_name(f"sim2real-xsvc-{suffix}-")
        for logical, suffix in (("PyWithModule", "pyimp"), ("PyWithoutModule", "pyplain"),
                                ("NodeWithModule", "nodeimp"))
    }
    # Registered first so they run after the stack delete: an invoke can recreate a log group.
    for fn_name in names.values():
        ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(token, names),
        Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(ctx, cfn, sid))
    status = _wait_status(ctx, cfn, stack_id, _TERMINAL_CREATE)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}, expected CREATE_COMPLETE: {_failure_reasons(cfn, stack_id)!r}"
    )

    physical = {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    assert all(physical[k] == v for k, v in names.items()), (
        f"function physical ids {physical!r} differ from the declared names {names!r}"
    )

    with_module = _invoke(lam, physical["PyWithModule"])
    assert "index.py" in with_module["files"] and "cfnresponse.py" in with_module["files"], (
        f"python package importing cfnresponse holds {with_module['files']!r}"
    )
    assert with_module["constants"] == ["SUCCESS", "FAILED"], (
        f"cfnresponse status constants were {with_module['constants']!r}"
    )

    without_module = _invoke(lam, physical["PyWithoutModule"])
    assert without_module["files"] == ["index.py"], (
        f"python package that never names cfnresponse holds {without_module['files']!r}"
    )

    node = _invoke(lam, physical["NodeWithModule"])
    assert "index.js" in node["files"] and any("cfn-response" in f for f in node["files"]), (
        f"node package requiring cfn-response holds {node['files']!r}"
    )
    assert node["constants"] == ["SUCCESS", "FAILED"], (
        f"cfn-response status constants were {node['constants']!r}"
    )

    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    }
    assert outputs.get("Reversed") == token[::-1], (
        f"custom resource answered through cfnresponse.send gave Outputs {outputs!r}, "
        f"expected Reversed={token[::-1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
