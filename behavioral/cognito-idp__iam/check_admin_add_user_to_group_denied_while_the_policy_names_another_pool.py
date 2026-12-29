"""admin-add-user-to-group-denied-while-the-policy-names-another-pool."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-add-user-to-group-denied-while-the-policy-names-another-pool"
GROUP = "group-roles"
SERVICES = ["cognito-idp", "iam"]

_ACTION = "cognito-idp:AdminAddUserToGroup"


def _teardown(undo, *not_found: str):
    """Cleanup for one resource: raise on any failure but its own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; succeeding is a failure of the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until_not(codes: tuple, fn, ctx, attempts: int = 10):
    """Call ``fn`` until it stops failing with one of ``codes``: the new key or policy is not live."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1 or (
                    left is not None and left < 60):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{codes} persisted over {attempts} attempts")


def _policy(resource: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": [_ACTION, "cognito-idp:AdminListGroupsForUser"],
        "Resource": resource}]})


def _groups(idp, pool_id: str, username: str) -> list[str]:
    return sorted(g["GroupName"] for g in idp.admin_list_groups_for_user(
        UserPoolId=pool_id, Username=username)["Groups"])


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IAM user whose policy allows AdminAddUserToGroup only on another pool is denied on this
    one and the user stays out of the group; once the policy names this pool the same call works.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/security_iam_service-with-iam.html
    """
    iam = ctx.client("iam")
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-xsvc-addgroup-pool-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    pool_arn = pool["Arn"]
    assert re.fullmatch(
        rf"arn:aws[\w-]*:cognito-idp:{re.escape(ctx.region)}:{ctx.account}:userpool/{re.escape(pool_id)}",
        pool_arn), "CreateUserPool returned an Arn of unexpected shape"
    other_pool_arn = pool_arn.rsplit("/", 1)[0] + f"/{ctx.region}_Nowhere0"

    idp.create_group(GroupName="editors", UserPoolId=pool_id)
    member = "member-two"
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")

    operator = ctx.unique_name("sim2real-xsvc-addgroup-op-")
    operator_arn = iam.create_user(UserName=operator, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=operator), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:user/{re.escape(operator)}", operator_arn), (
        "CreateUser returned an Arn of unexpected shape")
    iam.put_user_policy(UserName=operator, PolicyName="group-admin", PolicyDocument=_policy(other_pool_arn))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=operator, PolicyName="group-admin"), "NoSuchEntity"))
    key = iam.create_access_key(UserName=operator)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=operator, AccessKeyId=key_id), "NoSuchEntity"))
    assert re.fullmatch(r"(AKIA|ASIA)[A-Z0-9]{16,}", key_id), "CreateAccessKey returned an AccessKeyId of unexpected shape"
    assert isinstance(key["SecretAccessKey"], str) and key["SecretAccessKey"], (
        "CreateAccessKey returned no SecretAccessKey")
    signed = ctx.client("cognito-idp", creds={
        "aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]})

    def add():
        return signed.admin_add_user_to_group(UserPoolId=pool_id, Username=member, GroupName="editors")

    pause = 1.0
    for _ in range(10):  # a new access key is refused as unrecognized until it is live
        got = _refusal(add)
        if got[0] != "UnrecognizedClientException":
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    want = ("AccessDeniedException",
            f"User: {operator_arn} is not authorized to perform: {_ACTION} on resource: {pool_arn} "
            f"because no identity-based policy allows the {_ACTION} action")
    assert got == want, f"the add under a policy on another pool was refused with {got!r}, expected {want!r}"
    assert _groups(idp, pool_id, member) == [], "the denied add still placed the user in a group"

    iam.put_user_policy(UserName=operator, PolicyName="group-admin", PolicyDocument=_policy(pool_arn))
    _until_not(("AccessDeniedException", "UnrecognizedClientException"), add, ctx)
    assert _groups(idp, pool_id, member) == ["editors"], (
        f"after the grant the user's groups read {_groups(idp, pool_id, member)!r}, expected ['editors']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
