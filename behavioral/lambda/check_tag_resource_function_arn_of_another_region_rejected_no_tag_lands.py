"""tag-resource-function-arn-of-another-region-rejected-no-tag-lands."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-function-arn-of-another-region-rejected-no-tag-lands"
GROUP = "tagging"
SERVICES = ["lambda"]

_BODY = "def handler(event, context):\n    return None\n"

_POLICY_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown_of(fn, *gone_codes: str):
    """Cleanup that accepts only the given not-found codes as success and re-raises the rest."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", _BODY)
    return buf.getvalue()


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _settled_tags(lam, arn: str, want: dict[str, str], budget_s: float = 30.0) -> dict:
    """ListTags of ``arn`` polled until it equals ``want``; the last answer if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = lam.list_tags(Resource=arn)["Tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a function ARN whose Region is not the endpoint's and adds no tag to
    the same-named function here; the home-Region ARN with the same tags then applies them.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_TagResource.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    # Any Region other than the run's; the request is refused before it reaches that Region.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"

    role = ctx.unique_name("sim2real-tagreg-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_POLICY_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown_of(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-tagreg-")
    start = {"sim2real": CHECK}
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="fn.handler", Role=role_arn,
                Code={"ZipFile": _archive()}, Timeout=5, Tags=start,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown_of(lambda: lam.delete_function(FunctionName=fn),
                                "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    seen = _settled_tags(lam, arn, start)
    assert seen == start, f"the new function lists {seen!r}, want {start!r}"

    extra = {"owner": "payments"}
    foreign = f"arn:aws:lambda:{other}:{ctx.account}:function:{fn}"
    code, msg = _refusal_of(lambda: lam.tag_resource(Resource=foreign, Tags=extra))
    assert code == "ResourceNotFoundException", (
        f"TagResource with an ARN of another Region answered {code!r}"
    )
    # The message quotes the ARN's Region and the endpoint's Region, in that order.
    assert (msg.startswith("Functions from '") and msg.endswith("')")
            and msg.split("'")[2] == " are not reachable in this region ("), (
        f"TagResource with an ARN of another Region gave a message of {len(msg)} characters "
        "that does not say the Region is unreachable"
    )
    seen = lam.list_tags(Resource=arn)["Tags"]
    assert seen == start, f"after the refused TagResource the function lists {seen!r}, want {start!r}"

    lam.tag_resource(Resource=arn, Tags=extra)
    want = {**start, **extra}
    seen = _settled_tags(lam, arn, want)
    assert seen == want, f"after TagResource on the home ARN the function lists {seen!r}, want {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
