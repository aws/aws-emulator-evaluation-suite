"""framework-tags-read-through-list-tags."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "framework-tags-read-through-list-tags"
GROUP = "audit-frameworks"
SERVICES = ["backup"]

_SETTLE_WAIT_S = 180.0
_TAG_DOC = "https://docs.aws.amazon.com/general/latest/gr/aws_tagging.html"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted but should have been refused: {result!r}")


def _controls(scope_value: str) -> list[dict]:
    # A framework is unique by its controls, so the scope carries this run's own value.
    return [{
        "ControlName": "BACKUP_RESOURCES_PROTECTED_BY_BACKUP_PLAN",
        "ControlScope": {"ComplianceResourceTypes": ["DynamoDB"],
                         "Tags": {"sim2real-scope": scope_value}},
    }]


def _settled(backup, name: str, budget_s: float) -> dict:
    """DescribeFramework once its deployment is no longer in progress."""
    deadline = time.monotonic() + budget_s
    while True:
        described = backup.describe_framework(FrameworkName=name)
        if not described["DeploymentStatus"].endswith("_IN_PROGRESS"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"framework deployment still {described['DeploymentStatus']!r}")
        time.sleep(2.0)


def _gone(backup, name: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            backup.describe_framework(FrameworkName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"framework {name!r} still exists after its delete")
        time.sleep(2.0)


def _delete_if_present(backup, name: str, budget_s: float) -> None:
    try:
        _settled(backup, name, budget_s)
        backup.delete_framework(FrameworkName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _gone(backup, name, budget_s)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """FrameworkTags given at create are read back by ListTags on the framework's ARN, follow
    TagResource and UntagResource, and a reserved aws: key refuses the create outright.
    """
    backup = ctx.client("backup")
    name = ctx.unique_name("sim2real_fwtag_").replace("-", "_")
    left = ctx.time_left()
    budget_s = _SETTLE_WAIT_S if left is None else max(5.0, min(_SETTLE_WAIT_S, left / 4))

    created = backup.create_framework(
        FrameworkName=name,
        FrameworkControls=_controls(name),
        FrameworkTags={"sim2real": CHECK, "cost-centre": "ledger-audit"},
    )
    framework_arn = created["FrameworkArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:backup:{re.escape(ctx.region)}:{ctx.account}:framework:{re.escape(name)}"
        r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        framework_arn,
    ), "CreateFramework returned an ARN that is not the framework:<name>-<uuid> form"
    deleted = {"done": False}

    def _delete():
        if deleted["done"]:
            return
        # A delete is refused while the create is still deploying.
        _settled(backup, name, budget_s)
        backup.delete_framework(FrameworkName=name)
        _gone(backup, name, budget_s)

    ctx.on_cleanup(_delete)

    described = backup.describe_framework(FrameworkName=name)
    assert described["FrameworkArn"] == framework_arn, "DescribeFramework names another ARN"

    at_create = backup.list_tags(ResourceArn=framework_arn)["Tags"]
    assert at_create == {"sim2real": CHECK, "cost-centre": "ledger-audit"}, (
        f"ListTags on the new framework returned {at_create!r}"
    )

    backup.tag_resource(ResourceArn=framework_arn, Tags={"owner": "audit-team"})
    backup.untag_resource(ResourceArn=framework_arn, TagKeyList=["cost-centre"])
    edited = backup.list_tags(ResourceArn=framework_arn)["Tags"]
    assert edited == {"sim2real": CHECK, "owner": "audit-team"}, (
        f"after TagResource and UntagResource ListTags returned {edited!r}"
    )

    refused_name = f"{name}_r"
    # Registered before the refused create, so a target that accepts it does not keep it.
    ctx.on_cleanup(lambda: _delete_if_present(backup, refused_name, budget_s))
    code, message = _refusal(lambda: backup.create_framework(
        FrameworkName=refused_name,
        FrameworkControls=_controls(refused_name),
        FrameworkTags={"sim2real": CHECK, "aws:team": "ledger"},
    ))
    expected = (f"Invalid tags for framework {refused_name} on account {ctx.account}. "
                f"Learn more ({_TAG_DOC}).")
    assert (code, message) == ("InvalidParameterValueException", expected), (
        f"a reserved tag key was refused with {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: backup.describe_framework(FrameworkName=refused_name))
    assert (code, message) == (
        "ResourceNotFoundException", f"Framework {refused_name} not found in account {ctx.account}."
    ), f"the refused framework reads back as {code!r}: {message!r}"

    _settled(backup, name, budget_s)
    backup.delete_framework(FrameworkName=name)
    _gone(backup, name, budget_s)
    deleted["done"] = True
    code, message = _refusal(lambda: backup.list_tags(ResourceArn=framework_arn))
    assert (code, message) == ("ResourceNotFoundException", "Cannot find resource"), (
        f"ListTags on the deleted framework answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
