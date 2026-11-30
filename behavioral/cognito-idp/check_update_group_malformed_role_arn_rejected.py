"""update-group-malformed-role-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-group-malformed-role-arn-rejected"
GROUP = "negative-classes"
SERVICES = ["cognito-idp"]

# The ArnType pattern UpdateGroup validates RoleArn against, as the refusal quotes it.
_ARN_PATTERN = (r"arn:[\w+=/,.@-]+:[\w+=/,.@-]+:([\w+=/,.@-]*)?:[0-9]+:[\w+=/,.@-]+"
                r"(:[\w+=/,.@-]+)?(:[\w+=/,.@-]+)?")


def _undo(call, gone_code: str):
    """A cleanup that runs ``call`` and treats only ``gone_code`` as already deleted."""

    def cleanup() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return cleanup


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted: {outcome!r}")


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-grp-arn-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cognito-idp.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _listed_group(idp, pool_id: str, name: str) -> dict:
    for page in idp.get_paginator("list_groups").paginate(UserPoolId=pool_id):
        for group in page["Groups"]:
            if group["GroupName"] == name:
                return group
    return {}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateGroup refuses a RoleArn whose account field is not numeric, and applies none of the
    request: the description and role from the last accepted update stay in GetGroup and ListGroups.
    """
    idp = ctx.client("cognito-idp")
    role_arn = _role(ctx, ctx.client("iam"))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grp-arn-"), UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    name = ctx.unique_name("sim2real-ops-")
    idp.create_group(UserPoolId=pool_id, GroupName=name, Description="initial")

    # The legal neighbour: the same ARN with its numeric account is accepted.
    idp.update_group(UserPoolId=pool_id, GroupName=name, Description="accepted",
                     RoleArn=role_arn)
    group = idp.get_group(UserPoolId=pool_id, GroupName=name)["Group"]
    assert (group.get("Description"), group.get("RoleArn")) == ("accepted", role_arn), (
        f"the accepted update reads back as Description={group.get('Description')!r}, "
        f"RoleArn shape {str(group.get('RoleArn'))[:20]!r}"
    )

    malformed = role_arn.replace(f"::{ctx.account}:", "::account-id:")
    assert malformed != role_arn, "the role ARN did not carry the account field"
    got = _refusal(lambda: idp.update_group(UserPoolId=pool_id, GroupName=name,
                                            Description="refused", RoleArn=malformed))
    want = ("InvalidParameterException",
            f"1 validation error detected: Value '{malformed}' at 'roleArn' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_ARN_PATTERN}")
    assert got == want, f"UpdateGroup with a non-numeric account answered {got!r}, want {want!r}"

    after = idp.get_group(UserPoolId=pool_id, GroupName=name)["Group"]
    assert (after.get("Description"), after.get("RoleArn")) == ("accepted", role_arn), (
        f"the refused update changed the group: Description={after.get('Description')!r}, "
        f"RoleArn equals the accepted role: {after.get('RoleArn') == role_arn}"
    )
    deadline = time.monotonic() + 60
    while True:
        item = _listed_group(idp, pool_id, name)
        if item and (item.get("Description"), item.get("RoleArn")) == ("accepted", role_arn):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListGroups never showed the accepted description and role; last item "
                f"Description={item.get('Description')!r}"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
