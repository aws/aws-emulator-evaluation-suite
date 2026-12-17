"""service-linked-role-with-a-taken-custom-suffix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-linked-role-with-a-taken-custom-suffix-rejected"
GROUP = "overly-permissive"
SERVICES = ["iam"]

# A service whose service-linked role accepts a CustomSuffix.
_SERVICE = "autoscaling.amazonaws.com"
_PREFIX = "AWSServiceRoleForAutoScaling_"
_SLR_PATH = f"/aws-service-role/{_SERVICE}/"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is an assertion failure."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused and returned {out!r}")


def _drop_linked_role(iam, name: str) -> None:
    """Delete a service-linked role and wait until IAM no longer returns it."""
    try:
        iam.delete_service_linked_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    deadline = time.monotonic() + 50
    while True:
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchEntity":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"service-linked role {name} still exists 50 s after its deletion")
        time.sleep(2)


def _linked_roles_named(iam, name: str) -> list[dict]:
    pages = iam.get_paginator("list_roles").paginate(PathPrefix=_SLR_PATH)
    return [r for page in pages for r in page["Roles"] if r["RoleName"] == name]


def _assert_linked_role(ctx, role: dict, name: str) -> None:
    """A created service-linked role carries an AROA role id and an ARN under its service's path."""
    assert re.fullmatch(r"AROA[A-Z0-9]+", role["RoleId"]), (
        f"the linked role id {role['RoleId']!r} is not an AROA role id"
    )
    arn = rf"arn:aws[a-z-]*:iam::{ctx.account}:role{re.escape(_SLR_PATH)}{re.escape(name)}"
    assert re.fullmatch(arn, role["Arn"]), f"the linked role ARN has length {len(role['Arn'])} and another form"


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second service-linked role with a CustomSuffix already in use is refused with InvalidInput and
    leaves the first role as it was, while a new suffix succeeds.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateServiceLinkedRole.html
    """
    iam = ctx.client("iam")

    suffix = ctx.unique_name("s2r-")[-24:]
    linked = f"{_PREFIX}{suffix}"
    made = iam.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=suffix)["Role"]
    ctx.on_cleanup(lambda name=linked: _drop_linked_role(iam, name))
    assert made["RoleName"] == linked, f"the linked role is named {made['RoleName']!r}, expected {linked!r}"
    assert made["Path"] == _SLR_PATH, f"the linked role sits at path {made['Path']!r}"
    _assert_linked_role(ctx, made, linked)

    code, message = _refusal(
        lambda: iam.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=suffix)
    )
    expected = f"Service role name {linked} has been taken in this account, please try a different suffix."
    assert (code, message) == ("InvalidInput", expected), (
        f"a second linked role with the same suffix gave {code!r}: {message!r}"
    )
    survivors = _linked_roles_named(iam, linked)
    assert [r["RoleId"] for r in survivors] == [made["RoleId"]], (
        f"after the refused create, {len(survivors)} role(s) carry the name; expected only the first"
    )
    assert survivors[0]["CreateDate"] == made["CreateDate"], (
        f"the first linked role's CreateDate moved to {survivors[0]['CreateDate']!r}"
    )

    # Legal neighbour: one more character of suffix is a new role name and is accepted.
    other_suffix = f"{suffix}b"
    other_name = f"{_PREFIX}{other_suffix}"
    other = iam.create_service_linked_role(AWSServiceName=_SERVICE, CustomSuffix=other_suffix)["Role"]
    ctx.on_cleanup(lambda name=other_name: _drop_linked_role(iam, name))
    assert other["RoleName"] == other_name, f"the neighbour role is {other['RoleName']!r}"
    _assert_linked_role(ctx, other, other_name)
    assert other["RoleId"] != made["RoleId"], "the neighbour suffix returned the first role again"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
