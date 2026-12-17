"""update-creation-template-to-a-user-arn-rejected-keeps-the-role."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-creation-template-to-a-user-arn-rejected-keeps-the-role"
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


def _new_role(ctx, iam, label: str) -> str:
    """An IAM role ECR may assume, deleted at the end; returns its ARN."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecr.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    return arn


def _template_role(ecr, prefix: str):
    found = ecr.describe_repository_creation_templates(prefixes=[prefix])["repositoryCreationTemplates"]
    return [t.get("customRoleArn") for t in found if t["prefix"] == prefix]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateRepositoryCreationTemplate refuses a customRoleArn naming an IAM user with
    InvalidParameterException and the template keeps its role; moving it to another role works.
    """
    ecr = ctx.client("ecr")
    iam = ctx.client("iam")

    first = _new_role(ctx, iam, "rctf")
    second = _new_role(ctx, iam, "rcts")
    user = ctx.unique_name("sim2real-xsvc-rctu-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:user/{re.escape(user)}", user_arn), (
        f"CreateUser returned an ARN of unexpected shape: {user_arn!r}"
    )

    prefix = ctx.unique_name("sim2real-xsvc-rctu-").lower()
    ecr.create_repository_creation_template(
        prefix=prefix, appliedFor=["CREATE_ON_PUSH"], customRoleArn=first,
        resourceTags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository_creation_template(prefix=prefix),
                             "TemplateNotFoundException"))
    assert _template_role(ecr, prefix) == [first], "the new template does not read back its role"

    got = _refusal(lambda: ecr.update_repository_creation_template(
        prefix=prefix, customRoleArn=user_arn))
    assert got == ("InvalidParameterException", "Invalid role ARN supplied in request."), (
        f"updating customRoleArn to an IAM user's ARN answered {got!r}"
    )
    kept = _template_role(ecr, prefix)
    assert kept == [first], f"after the refused update the template's role is {kept!r}"

    updated = ecr.update_repository_creation_template(prefix=prefix, customRoleArn=second)
    assert updated["repositoryCreationTemplate"]["customRoleArn"] == second, (
        "the accepted update did not echo the second role"
    )
    moved = _template_role(ecr, prefix)
    assert moved == [second], f"after the accepted update the template's role is {moved!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
