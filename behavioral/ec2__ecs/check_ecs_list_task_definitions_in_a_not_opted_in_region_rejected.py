"""ecs-list-task-definitions-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-list-task-definitions-in-a-not-opted-in-region-rejected"
GROUP = "task-definition-inventory-region-sweep"
SERVICES = ["ec2", "ecs"]

_CODE = "UnrecognizedClientException"
_MESSAGE = "The security token included in the request is invalid."


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that fn() raises; an AssertionError if it returns a response."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call answered instead of being refused: {answer!r}")


def _retire_revision(ecs, td_arn: str) -> None:
    """Deregister the revision, then delete it: a deregistered revision stays INACTIVE until
    DeleteTaskDefinitions removes it. An already-deleted revision is fine; any other failure raises."""
    try:
        described = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=td_arn)
    out = ecs.delete_task_definitions(taskDefinitions=[td_arn])
    if out.get("failures"):
        raise AssertionError(f"DeleteTaskDefinitions reported {out['failures']!r}")


def _family_arns(ecs, family: str) -> list:
    pages = ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family)
    return [a for page in pages for a in page.get("taskDefinitionArns", [])]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTaskDefinitions sent to a Region the account has not opted in to is refused with
    UnrecognizedClientException rather than answered with an empty list, while the same call in
    the check's own Region lists the revision the check registered there.
    """
    ec2 = ctx.client("ec2")
    reachable = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    closed = sorted(r["RegionName"] for r in ec2.describe_regions(
        AllRegions=True,
        Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"])
    assert closed, "DescribeRegions(AllRegions=True) lists no not-opted-in Region"
    assert not set(closed) & reachable, (
        f"Regions {sorted(set(closed) & reachable)!r} are reported both not-opted-in and enabled")
    away = closed[-1]

    home = ctx.client("ecs")
    family = ctx.unique_name("sim2real-ecs-optin-td-")
    td_arn = home.register_task_definition(
        family=family,
        containerDefinitions=[{"name": "app", "image": "public.ecr.aws/docker/library/busybox:stable",
                               "memory": 128, "essential": True}],
        tags=[{"key": "sim2real", "value": family}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=td_arn: _retire_revision(home, a))
    assert td_arn == f"arn:aws:ecs:{ctx.region}:{ctx.account}:task-definition/{family}:1", (
        f"RegisterTaskDefinition returned the ARN {td_arn!r}")
    assert _family_arns(home, family) == [td_arn], (
        f"ListTaskDefinitions(familyPrefix) in {ctx.region} listed {_family_arns(home, family)!r}")

    code, message = _refusal(
        lambda: ctx.client("ecs", region=away).list_task_definitions(familyPrefix=family))
    assert code == _CODE, (
        f"ListTaskDefinitions in the not-opted-in Region {away!r} raised {code!r}, expected {_CODE!r}")
    assert message == _MESSAGE, f"the {_CODE} message was {message!r}, expected {_MESSAGE!r}"

    after = _family_arns(home, family)
    assert after == [td_arn], f"after the refused call the home Region lists {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
