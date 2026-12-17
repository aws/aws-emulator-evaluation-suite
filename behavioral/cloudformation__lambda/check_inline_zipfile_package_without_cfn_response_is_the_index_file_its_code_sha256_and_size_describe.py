"""inline-zipfile-package-without-cfn-response-is-the-index-file-its-code-sha256-and-size-describe."""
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

CHECK = "inline-zipfile-package-without-cfn-response-is-the-index-file-its-code-sha256-and-size-describe"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]

# Neither source names the response module.
_PY_SRC = (
    "def handler(event, context):\n"
    "    return {'runtime': 'python', 'token': event.get('token')}\n"
)

_NODE_SRC = (
    "exports.handler = async (event) => ({ runtime: 'node', token: event.token });\n"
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


def _check_package(ctx, lam, name: str, index: str, source: str) -> None:
    """The archive holds ``index`` alone with the template's source; CodeSha256/CodeSize describe it."""
    got = lam.get_function(FunctionName=name)
    body = _fetch_package(ctx, got["Code"]["Location"])
    archive = zipfile.ZipFile(io.BytesIO(body))
    assert archive.namelist() == [index], (
        f"the package of {name} holds {archive.namelist()!r}, expected [{index!r}]"
    )
    text = archive.read(index).decode()
    assert text == source, f"{index} of {name} does not hold the inline source: {text!r}"
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
    config = got["Configuration"]
    assert config["CodeSha256"] == digest, (
        f"CodeSha256 of {name} is {config['CodeSha256']!r}; the package it serves hashes to {digest!r}"
    )
    assert config["CodeSize"] == len(body), (
        f"CodeSize of {name} is {config['CodeSize']!r}; the package it serves is {len(body)} bytes"
    )


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Inline ZipFile code that never names cfn-response deploys, for Python and Node.js, as an
    archive holding only the index file; CodeSha256 and CodeSize are that archive's hash and size.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-code.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    py_name = ctx.unique_name("sim2real-xsvc-cfnpkg-py-")
    node_name = ctx.unique_name("sim2real-xsvc-cfnpkg-node-")
    _deploy(
        ctx,
        cfn,
        {
            "PyFn": _function(py_name, "python3.13", _PY_SRC),
            "NodeFn": _function(node_name, "nodejs22.x", _NODE_SRC),
        },
    )

    _check_package(ctx, lam, py_name, "index.py", _PY_SRC)
    _check_package(ctx, lam, node_name, "index.js", _NODE_SRC)

    token = ctx.unique_name("t-")
    for name, runtime in ((py_name, "python"), (node_name, "node")):
        out = lam.invoke(FunctionName=name, Payload=json.dumps({"token": token}).encode())
        text = out["Payload"].read().decode()
        assert "FunctionError" not in out, f"{name} reported {out.get('FunctionError')!r}: {text!r}"
        got = json.loads(text)
        assert got == {"runtime": runtime, "token": token}, f"{name} answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
