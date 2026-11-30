"""inline-zipfile-package-holds-only-index-unless-cfnresponse-is-imported."""

from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inline-zipfile-package-holds-only-index-unless-cfnresponse-is-imported"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]

# Reports whether a module beyond the inline file can be found, without failing either way.
_BARE_SRC = (
    "import importlib.util\n"
    "\n"
    "def handler(event, context):\n"
    "    found = importlib.util.find_spec('cfnresponse') is not None\n"
    "    return {'variant': 'bare', 'cfnresponse_found': found, 'token': event.get('token')}\n"
)

_RESPONDER_SRC = (
    "import cfnresponse\n"
    "\n"
    "def handler(event, context):\n"
    "    return {'variant': 'responder', 'success': cfnresponse.SUCCESS,\n"
    "            'failed': cfnresponse.FAILED, 'has_send': callable(cfnresponse.send),\n"
    "            'token': event.get('token')}\n"
)


def _template(bare_name: str, responder_name: str) -> str:
    def function(name: str, source: str) -> dict:
        return {
            "Type": "AWS::Lambda::Function",
            "Properties": {
                "FunctionName": name,
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["RunRole", "Arn"]},
                "Code": {"ZipFile": source},
                "MemorySize": 128,
                "Timeout": 15,
                "Tags": _TAGS,
            },
        }

    # The role carries no permissions: neither handler calls AWS or writes logs.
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
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "RunRole": role,
                "BareFn": function(bare_name, _BARE_SRC),
                "ResponderFn": function(responder_name, _RESPONDER_SRC),
            },
        }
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


def _fetch_package(ctx, location: str) -> zipfile.ZipFile:
    """GET the presigned package URL the target returned and open it as a zip archive."""
    url, headers = ctx.endpoint_route(location)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers=headers), timeout=60, context=tls
        ) as resp:
            body = resp.read()
    except urllib.error.HTTPError as exc:
        raise AssertionError(f"the package location answered HTTP {exc.code}") from exc
    return zipfile.ZipFile(io.BytesIO(body))


def _call(lam, name: str, token: str) -> dict:
    out = lam.invoke(FunctionName=name, Payload=json.dumps({"token": token}).encode())
    text = out["Payload"].read().decode()
    assert "FunctionError" not in out, f"{name} reported {out.get('FunctionError')!r}: {text!r}"
    return json.loads(text)


def _refusal(fn) -> tuple:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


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
    """An inline ZipFile deploys as a package holding only the index file with the template's
    source; only a function that imports cfnresponse also gets that response module packaged.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-lambda-function-code.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    bare = ctx.unique_name("sim2real-xsvc-inlbare-")
    responder = ctx.unique_name("sim2real-xsvc-inlresp-")
    holder: dict = {}

    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, holder))
    holder["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-inlpkg-"),
        TemplateBody=_template(bare, responder),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )["StackId"]
    stack = _settle(ctx, cfn, holder["id"])
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"stack ended {stack['StackStatus']!r}"

    bare_pkg = _fetch_package(ctx, lam.get_function(FunctionName=bare)["Code"]["Location"])
    assert bare_pkg.namelist() == ["index.py"], (
        f"the package of the function without cfnresponse holds {bare_pkg.namelist()!r}, expected ['index.py']"
    )
    bare_text = bare_pkg.read("index.py").decode()
    assert bare_text == _BARE_SRC, f"index.py does not hold the inline source: {bare_text!r}"

    resp_pkg = _fetch_package(ctx, lam.get_function(FunctionName=responder)["Code"]["Location"])
    resp_names = sorted(resp_pkg.namelist())
    assert resp_names == ["cfnresponse.py", "index.py"], (
        f"the package of the function importing cfnresponse holds {resp_names!r}, "
        "expected ['cfnresponse.py', 'index.py']"
    )
    resp_text = resp_pkg.read("index.py").decode()
    assert resp_text == _RESPONDER_SRC, f"index.py does not hold the inline source: {resp_text!r}"

    token = ctx.unique_name("t-")
    bare_out = _call(lam, bare, token)
    assert bare_out == {"variant": "bare", "cfnresponse_found": False, "token": token}, (
        f"the function without the import answered {bare_out!r}"
    )
    resp_out = _call(lam, responder, token)
    want = {
        "variant": "responder",
        "success": "SUCCESS",
        "failed": "FAILED",
        "has_send": True,
        "token": token,
    }
    assert resp_out == want, (
        f"the function importing cfnresponse answered {resp_out!r}, expected {want!r}"
    )

    cfn.delete_stack(StackName=holder["id"])
    gone = _settle(ctx, cfn, holder["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"stack delete ended {gone['StackStatus']!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=bare))
    expected = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bare}",
    )
    assert got == expected, (
        f"after the stack delete GetFunction answered {got!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
