"""put-resource-policy-empty-document-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'put-resource-policy-empty-document-rejected'
GROUP = 'resource-policy'
SERVICES = ['lambda']

_HANDLER_SRC = "def lambda_handler(event, context):\n    return 'pong'\n"


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("fn.py", _HANDLER_SRC)
    return data.getvalue()


def _cleanup(action, *absent_codes: str):
    """Wrap ``action`` so only the resource's not-found codes are swallowed."""

    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _failure(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; success raises AssertionError."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call unexpectedly succeeded with {value!r}")


def _function(ctx, lam, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-rpol-")
    ctx.on_cleanup(_cleanup(lambda: lam.delete_function(FunctionName=name),
                            "ResourceNotFoundException"))
    for attempt in range(8):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="fn.lambda_handler", Code={"ZipFile": _archive()},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("execution role was still not assumable after 8 attempts")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy needs a non-empty policy document: a same-account grant is stored and
    read back, while an empty Policy is refused and the function keeps no resource policy.
    """
    lam = ctx.client("lambda")
    unchecked = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-rpol-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    granted_arn = _function(ctx, lam, role_arn)
    empty_arn = _function(ctx, lam, role_arn)

    document = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "SameAccountRead", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "lambda:GetFunction", "Resource": granted_arn}]})
    put = lam.put_resource_policy(ResourceArn=granted_arn, Policy=document)
    ctx.on_cleanup(_cleanup(lambda: lam.delete_resource_policy(ResourceArn=granted_arn),
                            "ResourceNotFoundException"))
    stored = json.loads(lam.get_resource_policy(ResourceArn=granted_arn)["Policy"])
    assert [s.get("Sid") for s in stored["Statement"]] == ["SameAccountRead"], (
        f"the stored policy holds statements {stored['Statement']!r}"
    )
    assert put["RevisionId"], f"PutResourcePolicy returned no RevisionId: {put!r}"

    got = _failure(lambda: unchecked.put_resource_policy(ResourceArn=empty_arn, Policy=""))
    expected = (
        "ValidationException",
        "2 validation errors detected: Value '' at 'policy' failed to satisfy constraint: "
        "Member must have length greater than or equal to 1; Value '' at 'policy' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: [\\s\\S]+",
    )
    assert got == expected, f"empty Policy: expected {expected!r}, got {got!r}"

    after = _failure(lambda: lam.get_resource_policy(ResourceArn=empty_arn))
    assert after == (
        "ResourceNotFoundException",
        "The resource you requested does not exist.",
    ), f"the function refused an empty policy now reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
