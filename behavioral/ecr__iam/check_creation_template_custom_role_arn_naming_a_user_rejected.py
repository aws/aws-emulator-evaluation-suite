"""creation-template-custom-role-arn-naming-a-user-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "creation-template-custom-role-arn-naming-a-user-rejected"
GROUP = "repository-creation-template"
SERVICES = ["ecr", "iam"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateRepositoryCreationTemplate takes only an IAM role ARN as customRoleArn: the ARN of an
    IAM user the check creates is refused with InvalidParameterException and leaves no template,
    while the same request naming the check's own role is created and reads back that role.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")

    user = ctx.unique_name("sim2real-xsvc-rctu-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"CreateUser returned an ARN of unexpected shape: {user_arn!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-rctr-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecr.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
    )

    prefix = ctx.unique_name("sim2real-xsvc-rcta-").lower()
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_creation_template(prefix=prefix),
                             "TemplateNotFoundException"))

    def create(arn: str):
        return ecr.create_repository_creation_template(
            prefix=prefix, appliedFor=["CREATE_ON_PUSH"], customRoleArn=arn,
            resourceTags=[{"Key": "sim2real", "Value": CHECK}])

    got = _refusal(lambda: create(user_arn))
    assert got == ("InvalidParameterException", "Invalid role ARN supplied in request."), (
        f"a customRoleArn naming an IAM user answered {got!r}"
    )

    after = ecr.describe_repository_creation_templates(prefixes=[prefix])
    left = [t["prefix"] for t in after["repositoryCreationTemplates"]]
    assert left == [], f"after the refused create, the prefix lists templates {left!r}"

    created = create(role_arn)["repositoryCreationTemplate"]
    assert created["customRoleArn"] == role_arn, (
        f"the accepted template echoed customRoleArn {created.get('customRoleArn')!r}"
    )
    listed = ecr.describe_repository_creation_templates(prefixes=[prefix])
    roles = [t.get("customRoleArn") for t in listed["repositoryCreationTemplates"]
             if t["prefix"] == prefix]
    assert roles == [role_arn], (
        f"DescribeRepositoryCreationTemplates shows customRoleArn values {roles!r} for the prefix"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
