"""inline-zipfile-python-from-cfnresponse-import-is-not-packaged-and-fails-to-import-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from behavioral_harness import tags

CHECK = "inline-zipfile-python-from-cfnresponse-import-is-not-packaged-and-fails-to-import-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]

# Only a plain ``import cfnresponse`` statement gets the module packaged: a from-import does not.
_FROM_SRC = (
    "from cfnresponse import SUCCESS\n"
    "\n"
    "def handler(event, context):\n"
    "    return {'status': SUCCESS}\n"
)

# Loads the module by name at run time, without an import statement naming it.
_LATE_SRC = (
    "import importlib\n"
    "\n"
    "def handler(event, context):\n"
    "    try:\n"
    "        importlib.import_module('cfnresponse')\n"
    "    except ImportError as exc:\n"
    "        return {'error': type(exc).__name__, 'message': str(exc)}\n"
    "    return {'error': None}\n"
)


def _settle(ctx, cfn, stack_id: str, floor_s: float = 30.0) -> dict:
    """Poll the stack until no operation is in progress, within the check's remaining time."""
    left = ctx.time_left()
    budget = max(floor_s, (left if left is not None else 600.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(2)


def _remove_stack(ctx, cfn, holder: dict) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    stack_id = holder.get("id")
    if not stack_id:
        return
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = _settle(ctx, cfn, stack_id)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _deploy(ctx, cfn, resources: dict) -> None:
    """Create a stack of ``resources`` plus a permissionless execution role; deleted in cleanup."""
    # The role carries no permissions: no handler calls AWS or writes logs.
    role = {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            },
            "Tags": _TAGS,
        },
    }
    holder: dict = {}
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, holder))
    holder["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-cfnpkg-"),
        TemplateBody=json.dumps(
            {
                "AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {"RunRole": role, **resources},
            }
        ),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )["StackId"]
    stack = _settle(ctx, cfn, holder["id"])
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"


def _function(name: str, runtime: str, source: str) -> dict:
    return {
        "Type": "AWS::Lambda::Function",
        "Properties": {
            "FunctionName": name,
            "Runtime": runtime,
            "Handler": "index.handler",
            "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
            "Code": {"ZipFile": source},
            "MemorySize": 128,
            "Timeout": 15,
            "Tags": _TAGS,
        },
    }


def _fetch_package(ctx, location: str) -> bytes:
    """GET the presigned package URL the target returned; the archive's bytes."""
    url, headers = ctx.endpoint_route(location)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=60, context=tls
        ) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raise AssertionError(f"the package location answered HTTP {exc.code}") from exc


def _listing(ctx, lam, name: str) -> list:
    body = _fetch_package(ctx, lam.get_function(FunctionName=name)["Code"]["Location"])
    return zipfile.ZipFile(io.BytesIO(body)).namelist()


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "dp:api",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Python inline code that reaches cfnresponse without an ``import cfnresponse`` statement gets
    index.py alone: a from-import fails as Runtime.ImportModuleError, a late import as ModuleNotFoundError.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    from_name = ctx.unique_name("sim2real-xsvc-cfnpkg-from-")
    late_name = ctx.unique_name("sim2real-xsvc-cfnpkg-late-")
    _deploy(
        ctx,
        cfn,
        {
            "FromFn": _function(from_name, "python3.13", _FROM_SRC),
            "LateFn": _function(late_name, "python3.13", _LATE_SRC),
        },
    )

    for name in (from_name, late_name):
        names = _listing(ctx, lam, name)
        assert names == ["index.py"], f"the package of {name} holds {names!r}, expected ['index.py']"

    out = lam.invoke(FunctionName=from_name, Payload=b"{}")
    got = json.loads(out["Payload"].read())
    assert out.get("FunctionError") == "Unhandled", (
        f"the from-import function reported FunctionError {out.get('FunctionError')!r}: {got!r}"
    )
    want = {
        "errorType": "Runtime.ImportModuleError",
        "errorMessage": "Unable to import module 'index': No module named 'cfnresponse'",
    }
    seen = {k: got.get(k) for k in want}
    assert seen == want, f"the from-import function answered {got!r}, expected {want!r}"

    out = lam.invoke(FunctionName=late_name, Payload=b"{}")
    text = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"{late_name} reported {out.get('FunctionError')!r}: {text!r}"
    got = json.loads(text)
    want = {"error": "ModuleNotFoundError", "message": "No module named 'cfnresponse'"}
    assert got == want, f"the late import answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
