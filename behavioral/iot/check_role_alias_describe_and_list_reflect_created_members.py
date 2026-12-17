"""role-alias-describe-and-list-reflect-created-members."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-alias-describe-and-list-reflect-created-members"
GROUP = "role-aliases"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "credentials.iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _listed_aliases(iot) -> set:
    """Every role alias name ListRoleAliases returns, across all pages."""
    return {
        name
        for page in iot.get_paginator("list_role_aliases").paginate(pageSize=50)
        for name in page["roleAliases"]
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRoleAlias returns the alias, role ARN and credential duration CreateRoleAlias set,
    with the ARN the create answered and this account as owner; ListRoleAliases names the alias.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/authorizing-direct-aws.html
    """
    iam = ctx.client("iam")
    iot = ctx.client("iot")
    role_name = ctx.unique_name("sim2real-iotcred-")
    alias = ctx.unique_name("sim2real-ralias-")
    duration = 2700

    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_shape = rf"^arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}$"
    assert re.match(role_shape, role["Arn"]), f"CreateRole answered an Arn of unexpected shape: {role['Arn']!r}"

    created = iot.create_role_alias(
        roleAlias=alias,
        roleArn=role["Arn"],
        credentialDurationSeconds=duration,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_role_alias(roleAlias=alias), "ResourceNotFoundException")
    )
    assert created["roleAlias"] == alias, f"CreateRoleAlias answered {created['roleAlias']!r}, expected {alias!r}"
    arn_shape = rf"^arn:aws[a-z-]*:iot:{re.escape(ctx.region)}:{ctx.account}:rolealias/{re.escape(alias)}$"
    assert re.match(arn_shape, created["roleAliasArn"]), (
        f"roleAliasArn has an unexpected shape: {created['roleAliasArn']!r}"
    )

    desc = iot.describe_role_alias(roleAlias=alias)["roleAliasDescription"]
    assert desc["roleAlias"] == alias, f"DescribeRoleAlias names {desc['roleAlias']!r}, expected {alias!r}"
    assert desc["roleArn"] == role["Arn"], "DescribeRoleAlias returned a roleArn other than the one the create set"
    assert desc["credentialDurationSeconds"] == duration, (
        f"credentialDurationSeconds read back as {desc['credentialDurationSeconds']!r}, expected {duration}"
    )
    assert desc["roleAliasArn"] == created["roleAliasArn"], (
        "DescribeRoleAlias returned a roleAliasArn other than the one CreateRoleAlias answered"
    )
    assert desc["owner"] == ctx.account, "DescribeRoleAlias names an owner other than the calling account"
    assert desc["lastModifiedDate"] >= desc["creationDate"], (
        f"lastModifiedDate {desc['lastModifiedDate']!r} precedes creationDate {desc['creationDate']!r}"
    )

    deadline = time.monotonic() + 30.0
    while alias not in _listed_aliases(iot):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRoleAliases never named {alias!r}")
        time.sleep(1.0)

    iot.delete_role_alias(roleAlias=alias)
    gone_code, gone_message = _refusal(lambda: iot.describe_role_alias(roleAlias=alias))
    assert gone_code == "ResourceNotFoundException", f"DescribeRoleAlias after the delete answered {(gone_code, gone_message)!r}"
    assert gone_message.startswith("Role alias ") and gone_message.endswith(" not found"), (
        f"DescribeRoleAlias after the delete answered message {gone_message!r}"
    )
    assert alias in gone_message, f"the not-found message does not name the deleted alias: {gone_message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
