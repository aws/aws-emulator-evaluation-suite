"""list-tags-answers-only-the-named-function-through-tag-changes-and-name-reuse."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tags-answers-only-the-named-function-through-tag-changes-and-name-reuse"
GROUP = "tagging"
SERVICES = ["lambda"]

_CODE = "def handler(event, context):\n    return 'ok'\n"

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _on_teardown(fn, *gone_codes: str):
    """Teardown wrapper: the named not-found codes mean already gone, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("h.py", _CODE)
    return buf.getvalue()


def _refused(fn) -> tuple[str, str]:
    """(code, message) of what ``fn`` raises; a normal return fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _create(ctx, lam, name: str, role_arn: str, labels: dict[str, str]) -> str:
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="h.handler", Role=role_arn,
                Code={"ZipFile": _zip()}, Timeout=5, Tags=labels,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_on_teardown(lambda n=name: lam.delete_function(FunctionName=n),
                                "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _tags_once_equal(lam, arn: str, want: dict[str, str], budget_s: float = 30.0) -> dict:
    """ListTags of ``arn`` polled until it equals ``want``; the last answer when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = lam.list_tags(Resource=arn)["Tags"]
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTags answers the tags of exactly the function its ARN names: a tag change on one
    function never shows on another, and a function re-created under a deleted name starts fresh.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-tags.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-lstags-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_on_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    left_name = ctx.unique_name("sim2real-lstags-a-")
    right_name = ctx.unique_name("sim2real-lstags-b-")
    left_tags = {"sim2real": CHECK, "team": "alpha"}
    right_tags = {"sim2real": CHECK, "team": "beta", "tier": "gold"}
    left = _create(ctx, lam, left_name, role_arn, left_tags)
    right = _create(ctx, lam, right_name, role_arn, right_tags)

    seen = _tags_once_equal(lam, left, left_tags)
    assert seen == left_tags, f"ListTags on the first function gave {seen!r}, want {left_tags!r}"
    seen = _tags_once_equal(lam, right, right_tags)
    assert seen == right_tags, f"ListTags on the second function gave {seen!r}, want {right_tags!r}"

    lam.tag_resource(Resource=left, Tags={"stage": "one"})
    left_tags = {**left_tags, "stage": "one"}
    lam.untag_resource(Resource=right, TagKeys=["tier"])
    right_tags = {"sim2real": CHECK, "team": "beta"}
    seen = _tags_once_equal(lam, left, left_tags)
    assert seen == left_tags, f"after tagging, the first function lists {seen!r}, want {left_tags!r}"
    seen = _tags_once_equal(lam, right, right_tags)
    assert seen == right_tags, (
        f"after untagging, the second function lists {seen!r}, want {right_tags!r}"
    )
    tagged = lam.get_function(FunctionName=left_name).get("Tags")
    assert tagged == left_tags, f"GetFunction reports tags {tagged!r}, ListTags {left_tags!r}"

    lam.delete_function(FunctionName=left_name)
    code, msg = _refused(lambda: lam.list_tags(Resource=left))
    assert code == "ResourceNotFoundException", (
        f"ListTags on the deleted function's ARN answered {code!r}"
    )
    assert msg.startswith("Function not found: arn:") and msg.endswith(f":function:{left_name}"), (
        f"ListTags on the deleted function's ARN gave a message of {len(msg)} characters "
        "that does not name the missing function's ARN"
    )

    reborn_tags = {"sim2real": CHECK, "team": "gamma"}
    reborn = _create(ctx, lam, left_name, role_arn, reborn_tags)
    assert reborn == left, f"the re-created function's ARN {reborn!r} differs from {left!r}"
    seen = _tags_once_equal(lam, reborn, reborn_tags)
    assert seen == reborn_tags, (
        f"the re-created function lists {seen!r}; only its own {reborn_tags!r} may appear"
    )
    seen = lam.list_tags(Resource=right)["Tags"]
    assert seen == right_tags, f"the second function now lists {seen!r}, want {right_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
