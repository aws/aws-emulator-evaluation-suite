"""untag-resource-tag-key-past-128-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-resource-tag-key-past-128-chars-rejected"
GROUP = "tagging"
SERVICES = ["lambda"]

_CODE = "def go(event, context):\n    return None\n"

# A tag key is 1..128 characters; the stored key is exactly at the ceiling.
_KEY_AT_CEILING = "k" * 128
_KEY_PAST_CEILING = "k" * 129


def _refused(op):
    try:
        out = op()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted where a refusal was expected: {out!r}")


def _cleanup(op, *absent):
    def go():
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _CODE)
    return data.getvalue()


def _make_function(ctx, lam, name: str) -> str:
    """An inline-code function on its own execution role; returns the function ARN."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-untag-role-")
    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="fn.go",
                Code={"ZipFile": _archive()},
                Tags={"sim2real": CHECK, _KEY_AT_CEILING: "edge"},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Lambda may assume it.
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert fn_arn, "the execution role did not become usable by Lambda"
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    return fn_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UntagResource refuses a 129-character tag key and leaves every tag in place, while a
    128-character key, the ceiling, is removed and the remaining tags survive."""
    lam = ctx.client("lambda")
    arn = _make_function(ctx, lam, ctx.unique_name("sim2real-untag-"))

    code, message = _refused(lambda: lam.untag_resource(Resource=arn, TagKeys=[_KEY_PAST_CEILING]))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '[{_KEY_PAST_CEILING}]' at 'tagKeys' failed to "
        "satisfy constraint: Member must satisfy constraint: [Member must have length less "
        "than or equal to 128, Member must have length greater than or equal to 1, Member "
        r"must satisfy regular expression pattern: ([\p{L}\p{Z}\p{N}_.:/=+\-@]*), "
        "Member must not be null]",
    ), f"a 129-character tag key was answered with {code!r}: {message!r}"

    held = lam.list_tags(Resource=arn)["Tags"]
    assert held == {"sim2real": CHECK, _KEY_AT_CEILING: "edge"}, (
        f"after the refused untag the function carries tag keys {sorted(held)!r}"
    )

    lam.untag_resource(Resource=arn, TagKeys=[_KEY_AT_CEILING])
    remaining = lam.get_function(FunctionName=arn)["Tags"]
    assert remaining == {"sim2real": CHECK}, (
        f"removing the 128-character key left tag keys {sorted(remaining)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
