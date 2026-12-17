"""update-function-code-image-uri-on-a-zip-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-image-uri-on-a-zip-function-rejected"
GROUP = "function-code"
SERVICES = ["lambda"]

_SOURCE = '''
def handler(event, context):
    return {{"build": "{build}"}}
'''

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _archive(build: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _SOURCE.format(build=build))
    return out.getvalue()


def _build_served(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke answered {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:300]!r}"
    )
    return json.loads(body)["build"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A .zip function refuses new code given as a container ImageUri and keeps serving its code,
    while a ZipFile update, which names no package type, replaces the code it runs.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-zipimg-")

    role_name = ctx.unique_name("sim2real-zipimg-role-")
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_ASSUME),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role, Handler="fn.handler",
                Code={"ZipFile": _archive("one")}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by Lambda for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    before = lam.get_function_configuration(FunctionName=name)
    assert before["PackageType"] == "Zip", f"new function has PackageType {before['PackageType']!r}"
    assert _build_served(lam, name) == "one", "the new function did not serve its first build"

    image = f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{name}:latest"
    got = _refusal(lambda: lam.update_function_code(FunctionName=name, ImageUri=image))
    assert got == ("InvalidParameterValueException",
                   "Please don't provide ImageUri when updating a function with packageType Zip."), (
        f"UpdateFunctionCode with ImageUri on a .zip function gave {got!r}"
    )

    after = lam.get_function_configuration(FunctionName=name)
    assert (after["PackageType"], after["CodeSha256"], after["RevisionId"]) == (
        "Zip", before["CodeSha256"], before["RevisionId"]), (
        f"the refused update changed the function: PackageType {after['PackageType']!r}, "
        f"code unchanged {after['CodeSha256'] == before['CodeSha256']}, "
        f"revision unchanged {after['RevisionId'] == before['RevisionId']}"
    )
    assert _build_served(lam, name) == "one", "the refused update changed the code served"

    updated = lam.update_function_code(FunctionName=name, ZipFile=_archive("two"))
    assert updated["PackageType"] == "Zip", f"ZipFile update reported {updated['PackageType']!r}"
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    final = lam.get_function_configuration(FunctionName=name)
    assert final["CodeSha256"] != before["CodeSha256"] and final["PackageType"] == "Zip", (
        f"after the ZipFile update the code changed {final['CodeSha256'] != before['CodeSha256']} "
        f"and PackageType is {final['PackageType']!r}"
    )
    served = _build_served(lam, name)
    assert served == "two", f"after the ZipFile update the function served build {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
