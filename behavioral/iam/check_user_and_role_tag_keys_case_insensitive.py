"""user-and-role-tag-keys-case-insensitive."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-and-role-tag-keys-case-insensitive"
GROUP = "tagging"
SERVICES = ["iam"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """User and role tag keys are case-insensitive: a key differing only in case replaces the tag,
    keeps one entry under the original key, and UntagRole with any casing removes it.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_tags.html
    """
    iam = ctx.client("iam")
    user = ctx.unique_name("sim2real-behav-tagcase-u-")
    role = ctx.unique_name("sim2real-behav-tagcase-r-")

    iam.create_user(UserName=user)
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    iam.tag_user(UserName=user, Tags=[{"Key": "Department", "Value": "finance"}])
    iam.tag_user(UserName=user, Tags=[{"Key": "department", "Value": "hr"}])
    user_tags = iam.list_user_tags(UserName=user)["Tags"]
    assert len(user_tags) == 1, (
        f"Department and department are one key on a user, so one tag must remain: {user_tags!r}"
    )
    assert user_tags[0]["Value"] == "hr", f"the second TagUser must replace the value: {user_tags!r}"

    iam.tag_role(RoleName=role, Tags=[{"Key": "CostCenter", "Value": "1234"}])
    iam.tag_role(RoleName=role, Tags=[{"Key": "COSTCENTER", "Value": "5678"}])
    role_tags = iam.list_role_tags(RoleName=role)["Tags"]
    assert [t["Value"] for t in role_tags] == ["5678"], (
        f"CostCenter and COSTCENTER are one key on a role: {role_tags!r}"
    )
    iam.untag_role(RoleName=role, TagKeys=["costcenter"])
    after = iam.list_role_tags(RoleName=role)["Tags"]
    assert after == [], f"UntagRole costcenter must remove the CostCenter tag, left {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
