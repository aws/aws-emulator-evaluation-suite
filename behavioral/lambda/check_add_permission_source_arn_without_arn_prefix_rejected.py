"""add-permission-source-arn-without-arn-prefix-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-permission-source-arn-without-arn-prefix-rejected"
GROUP = "resource-policy"
SERVICES = ["lambda"]

_SOURCE_ARN_PATTERN = (
    r"arn:(aws[a-zA-Z0-9-]*):([a-zA-Z0-9\-])+:((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?"
    r"-[a-z]+-\d{1})?:(\d{12})?:(.*)"
)

_HANDLER = "def handler(event, context):\n    return {'echo': event}\n"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-srcarn-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _function(ctx, lam, name: str, role_arn: str) -> None:
    """Create the function, waiting out the new role's propagation with a bounded backoff."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="app.handler",
                Code={"ZipFile": _package()},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("the execution role never became assumable by Lambda")
    ctx.on_cleanup(
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AddPermission refuses a SourceArn that is not ARN-shaped and writes no policy statement,
    while the same grant with a well-formed bucket ARN is stored as an ArnLike condition."""
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-srcarn-")
    _function(ctx, lam, fn, _execution_role(ctx))
    bucket = ctx.unique_name("sim2real-srcarn-bkt-").lower()

    bad = f"s3:::{bucket}"
    code, message = _refusal(lambda: lam.add_permission(
        FunctionName=fn,
        StatementId="refused-grant",
        Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com",
        SourceArn=bad,
        SourceAccount=ctx.account,
    ))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'sourceArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_SOURCE_ARN_PATTERN}",
    ), f"a SourceArn without the arn: prefix gave {code!r}: {message!r}"

    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    code, message = _refusal(lambda: lam.get_policy(FunctionName=fn))
    assert (code, message) == (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    ), f"after the refused grant the function's policy read gave {code!r}: {message!r}"

    good = f"arn:aws:s3:::{bucket}"
    lam.add_permission(
        FunctionName=fn,
        StatementId="accepted-grant",
        Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com",
        SourceArn=good,
        SourceAccount=ctx.account,
    )
    statements = json.loads(lam.get_policy(FunctionName=fn)["Policy"])["Statement"]
    sids = sorted(s["Sid"] for s in statements)
    assert sids == ["accepted-grant"], f"the stored policy holds statements {sids!r}"
    stmt = statements[0]
    assert stmt["Resource"] == fn_arn, f"the grant targets {stmt['Resource']!r}"
    assert stmt["Condition"]["ArnLike"] == {"AWS:SourceArn": good}, (
        f"the SourceArn condition was stored as {stmt['Condition']!r}"
    )
    assert stmt["Condition"]["StringEquals"] == {"AWS:SourceAccount": ctx.account}, (
        "the SourceAccount condition was not stored as StringEquals on the caller's account"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
