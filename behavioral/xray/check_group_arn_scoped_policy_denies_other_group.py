"""group-arn-scoped-policy-denies-other-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-arn-scoped-policy-denies-other-group"
GROUP = "resource-permissions"
SERVICES = ["xray"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_permitted(fn, attempts: int = 10):
    """``fn()`` once the new user's key and policy have propagated (bounded backoff)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException",
                            "InvalidSignatureException") or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy that allows xray:GetGroup and UpdateGroup on one group's ARN lets that
    group be read and changed, and refuses both on a second group, which stays unchanged.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/security_iam_id-based-policy-examples.html
    """
    xray = ctx.client("xray")
    iam = ctx.client("iam")
    allowed = ctx.unique_name("sim2real-gpa-")
    other = ctx.unique_name("sim2real-gpb-")

    allowed_arn = xray.create_group(
        GroupName=allowed, FilterExpression=f'service("{allowed}")'
    )["Group"]["GroupARN"]
    ctx.on_cleanup(_teardown(lambda n=allowed: xray.delete_group(GroupName=n),
                             "InvalidRequestException"))
    xray.create_group(GroupName=other, FilterExpression=f'service("{other}")')
    ctx.on_cleanup(_teardown(lambda n=other: xray.delete_group(GroupName=n),
                             "InvalidRequestException"))

    user = ctx.unique_name("sim2real-gpu-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda u=user: iam.delete_user(UserName=u), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["xray:GetGroup", "xray:UpdateGroup"],
            "Resource": allowed_arn,
        }],
    }
    iam.put_user_policy(UserName=user, PolicyName="one-group", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda u=user: iam.delete_user_policy(UserName=u, PolicyName="one-group"), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda u=user, k=key["AccessKeyId"]: iam.delete_access_key(UserName=u, AccessKeyId=k),
        "NoSuchEntity",
    ))
    scoped = ctx.client("xray", creds={
        "aws_access_key_id": key["AccessKeyId"],
        "aws_secret_access_key": key["SecretAccessKey"],
    })

    read = _until_permitted(lambda: scoped.get_group(GroupName=allowed))
    assert read["Group"]["GroupARN"] == allowed_arn, (
        f"the scoped user read a group with a different ARN shape: {read['Group']!r}"
    )
    new_filter = f'service("{allowed}-v2")'
    scoped.update_group(GroupName=allowed, FilterExpression=new_filter)
    after = xray.get_group(GroupName=allowed)["Group"]["FilterExpression"]
    assert after == new_filter, f"the permitted UpdateGroup left the filter at {after!r}"

    got = _refusal(lambda: scoped.get_group(GroupName=other))
    assert got == ("AccessDeniedException", (
        f"User: {user_arn} is not authorized to perform: xray:GetGroup on resource: {other} "
        "because no identity-based policy allows the xray:GetGroup action"
    )), (
        f"GetGroup on the group outside the policy's Resource gave {got!r}"
    )
    got = _refusal(lambda: scoped.update_group(GroupName=other, FilterExpression=new_filter))
    assert got == ("AccessDeniedException", (
        f"User: {user_arn} is not authorized to perform: xray:UpdateGroup on resource: {other} "
        "because no identity-based policy allows the xray:UpdateGroup action"
    )), (
        f"UpdateGroup on the group outside the policy's Resource gave {got!r}"
    )
    untouched = xray.get_group(GroupName=other)["Group"]["FilterExpression"]
    assert untouched == f'service("{other}")', (
        f"the refused UpdateGroup changed the other group's filter to {untouched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
