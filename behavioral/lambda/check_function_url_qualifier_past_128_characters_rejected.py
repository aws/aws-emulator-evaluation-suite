"""function-url-qualifier-past-128-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-url-qualifier-past-128-characters-rejected"
GROUP = "function-url"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'echo': event}\n"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(undo, gone_code):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return go


def _clear_log_group(logs, name):
    """Delete the function's log group until three reads in a row find none."""
    deadline = time.monotonic() + 40
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _drop(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing")
            time.sleep(2)


def _own_role(ctx, iam):
    name = ctx.unique_name("sim2real-urlq-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _own_function(ctx, lam, logs, role_arn, tag_map=None):
    name = ctx.unique_name("sim2real-urlq-fn-")
    ctx.on_cleanup(lambda: _clear_log_group(logs, f"/aws/lambda/{name}"))
    code = _zip_bytes()
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": code},
                                Tags=tag_map or {"sim2real": CHECK})
            break
        except ClientError as exc:
            # A role IAM has just created may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20)
    ctx.on_cleanup(_drop(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A 128-character alias both serves invocations and takes an AWS_IAM function URL, while
    CreateFunctionUrlConfig refuses a 129-character Qualifier and adds no URL configuration.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = _own_function(ctx, lam, logs, _own_role(ctx, iam))

    alias = "q" + "7" * 127
    lam.create_alias(FunctionName=fn, Name=alias, FunctionVersion="$LATEST")
    ctx.on_cleanup(_drop(lambda: lam.delete_alias(FunctionName=fn, Name=alias),
                         "ResourceNotFoundException"))
    out = lam.invoke(FunctionName=fn, Qualifier=alias, Payload=json.dumps({"n": 128}).encode())
    body = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None and body == {"echo": {"n": 128}}, (
        f"invoking through the 128-character alias returned {out.get('FunctionError')!r} {body!r}"
    )

    made = lam.create_function_url_config(FunctionName=fn, Qualifier=alias, AuthType="AWS_IAM")
    ctx.on_cleanup(_drop(lambda: lam.delete_function_url_config(FunctionName=fn, Qualifier=alias),
                         "ResourceNotFoundException"))
    assert made["FunctionArn"].endswith(f":{fn}:{alias}"), (
        f"the URL config's function ARN does not end with the alias; tail {made['FunctionArn'][-140:]!r}"
    )
    read = lam.get_function_url_config(FunctionName=fn, Qualifier=alias)
    assert read["AuthType"] == "AWS_IAM", f"stored AuthType is {read['AuthType']!r}"
    assert read["FunctionUrl"] == made["FunctionUrl"], "the URL read back is not the one created"

    longer = alias + "8"
    code, msg = _refusal(lambda: lam.create_function_url_config(
        FunctionName=fn, Qualifier=longer, AuthType="AWS_IAM"))
    want = (f"1 validation error detected: Value '{longer}' at 'qualifier' failed to satisfy "
            "constraint: Member must have length less than or equal to 128")
    assert (code, msg) == ("ValidationException", want), (
        f"a 129-character Qualifier drew {code!r}: {msg!r}"
    )

    listed = [c["FunctionArn"] for page in lam.get_paginator("list_function_url_configs")
              .paginate(FunctionName=fn) for c in page["FunctionUrlConfigs"]]
    assert len(listed) == 1 and listed[0] == made["FunctionArn"], (
        f"expected only the alias's URL config, found {len(listed)} configuration(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
