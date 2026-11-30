"""untag-resource-key-outside-character-set-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-key-outside-character-set-rejected"
GROUP = "tagging"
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
    name = ctx.unique_name("sim2real-untag-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _own_function(ctx, lam, logs, role_arn, tag_map=None):
    name = ctx.unique_name("sim2real-untag-fn-")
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a tag key holding `#` and removes nothing, while the same call with a
    legal key removes exactly that tag.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    start = {"sim2real": CHECK, "team": "blue", "stage": "beta"}
    fn = _own_function(ctx, lam, logs, _own_role(ctx, iam), start)
    arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]

    code, msg = _refusal(lambda: lam.untag_resource(Resource=arn, TagKeys=["team#x"]))
    want = ("1 validation error detected: Value '[team#x]' at 'tagKeys' failed to satisfy "
            "constraint: Member must satisfy constraint: [Member must have length less than or "
            "equal to 128, Member must have length greater than or equal to 1, Member must satisfy "
            r"regular expression pattern: ([\p{L}\p{Z}\p{N}_.:/=+\-@]*), Member must not be null]")
    assert (code, msg) == ("ValidationException", want), f"untagging `team#x` drew {code!r}: {msg!r}"
    unchanged = lam.list_tags(Resource=arn)["Tags"]
    assert unchanged == start, f"a refused untag changed the tags to {unchanged!r}"

    lam.untag_resource(Resource=arn, TagKeys=["team"])
    left = lam.list_tags(Resource=arn)["Tags"]
    assert left == {"sim2real": CHECK, "stage": "beta"}, f"after untagging `team` the tags are {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
