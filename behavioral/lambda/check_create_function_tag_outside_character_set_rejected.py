"""create-function-tag-outside-character-set-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-tag-outside-character-set-rejected"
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
    name = ctx.unique_name("sim2real-tagchr-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _own_function(ctx, lam, logs, role_arn, tag_map=None):
    name = ctx.unique_name("sim2real-tagchr-fn-")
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
    """CreateFunction refuses a tag key or value holding `#`, creating no function, while tags made
    only of letters (accented included), digits, spaces and _.:/=+-@ are stored exactly as sent.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    role = _own_role(ctx, iam)
    code_zip = _zip_bytes()

    refused = ctx.unique_name("sim2real-tagchr-no-")
    for tag_map, rendered in (
        ({"cost#centre": "ops"}, "{cost#centre=ops}"),
        ({"cost-centre": "ops#1"}, "{cost-centre=ops#1}"),
    ):
        side = "keys" if "#" in next(iter(tag_map)) else "values"
        code, msg = _refusal(lambda tm=tag_map: lam.create_function(
            FunctionName=refused, Runtime="python3.13", Role=role, Handler="main.handler",
            Code={"ZipFile": code_zip}, Tags=tm))
        if side == "keys":
            terms = ("Member must have length less than or equal to 128, Member must have length "
                     "greater than or equal to 1, ")
            tail = "]"
            label = "Map keys"
        else:
            terms = ("Member must have length less than or equal to 256, Member must have length "
                     "greater than or equal to 0, ")
            tail = ", Member must not be null]"
            label = "Map value"
        want = (
            f"1 validation error detected: Value '{rendered}' at 'tags' failed to satisfy "
            f"constraint: {label} must satisfy constraint: [{terms}"
            r"Member must satisfy regular expression pattern: ([\p{L}\p{Z}\p{N}_.:/=+\-@]*)" + tail
        )
        assert (code, msg) == ("ValidationException", want), (
            f"tags {tag_map!r} drew {code!r}: {msg!r}"
        )
    gone, gone_msg = _refusal(lambda: lam.get_function(FunctionName=refused))
    assert gone == "ResourceNotFoundException", (
        f"a refused CreateFunction left something readable: {gone!r} {gone_msg!r}"
    )

    logs = ctx.client("logs")
    legal = {"sim2real": CHECK, "Kostenstelle Größe": "année 2026", "a_b.c:d/e=f+g-h@i": "z 9"}
    fn = _own_function(ctx, lam, logs, role, legal)
    arn = lam.get_function(FunctionName=fn)["Configuration"]["FunctionArn"]
    stored = lam.list_tags(Resource=arn)["Tags"]
    assert stored == legal, f"ListTags returned {stored!r}, expected {legal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
