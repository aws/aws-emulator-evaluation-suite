"""list-tasks-single-result-pages-walk-own-cluster-tasks-by-next-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tasks-single-result-pages-walk-own-cluster-tasks-by-next-token"
GROUP = "pagination"
SERVICES = ["ecs", "ec2"]

# AWS-published Amazon Linux 2023 image index, pinned by digest.
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_TASK_ARN = re.compile(r"^arn:aws[a-z-]*:ecs:[a-z0-9-]+:\d{12}:task/[A-Za-z0-9_-]+/[0-9a-f]{32}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stop_and_wait(ctx, ecs, cluster: str, arns: list[str]) -> None:
    """Stop each task, then poll until every one reads STOPPED."""
    if not arns:
        return
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="teardown")
    deadline = time.monotonic() + max(60.0, min(600.0, ctx.time_left() - 30.0))
    while True:
        tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        left = {t["taskArn"]: t["lastStatus"] for t in tasks if t["lastStatus"] != "STOPPED"}
        if not left:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tasks did not reach STOPPED: {left!r}")
        time.sleep(2)


def _delete_group(ctx, ec2, group_id: str) -> None:
    """Wait until no interface uses the group, then delete it."""
    deadline = time.monotonic() + max(60.0, min(600.0, ctx.time_left() - 10.0))
    while True:
        if not ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group_id]}]
        )["NetworkInterfaces"]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interfaces still attached to security group {group_id}")
        time.sleep(2)
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _list_until(ctx, ecs, cluster: str, want: set[str]) -> None:
    """Poll an unpaged listing of the cluster until it holds every task just started."""
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 120.0))
    while True:
        seen = set(ecs.list_tasks(cluster=cluster)["taskArns"])
        if want <= seen:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"listing shows {len(seen & want)} of {len(want)} started tasks")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTasks with maxResults 1 returns one task and a nextToken; passing the token back
    walks the cluster's remaining task with no task repeated, and the last page has no token.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ListTasks.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    tag = [{"key": "sim2real", "value": CHECK}]

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-lt-sg-"),
        Description="sim2real task group with no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ctx, ec2, g))

    cluster = ctx.unique_name("sim2real-lt-")
    ecs.create_cluster(clusterName=cluster, tags=tag)
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    family = ctx.unique_name("sim2real-lt-td-")
    td_arn = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "600"]}],
        tags=tag,
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_definition(arn=td_arn) -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_drop_definition)

    started = ecs.run_task(
        cluster=cluster,
        taskDefinition=td_arn,
        launchType="FARGATE",
        count=2,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": net.subnet_ids[:1], "securityGroups": [group_id],
            "assignPublicIp": "ENABLED"}},
        tags=tag,
    )
    arns = [t["taskArn"] for t in started["tasks"]]
    ctx.on_cleanup(lambda a=list(arns): _stop_and_wait(ctx, ecs, cluster, a))
    assert started["failures"] == [], f"RunTask reported failures: {started['failures']!r}"
    assert len(arns) == 2, f"RunTask count=2 started {len(arns)} task(s)"
    bad = [a for a in arns if not _TASK_ARN.match(a) or f":task/{cluster}/" not in a]
    assert not bad, f"{len(bad)} task ARN(s) are not task ARNs under the cluster"
    own = set(arns)
    assert len(own) == 2, "RunTask returned the same task ARN twice"

    _list_until(ctx, ecs, cluster, own)

    first = ecs.list_tasks(cluster=cluster, maxResults=1)
    assert len(first["taskArns"]) == 1, (
        f"first page with maxResults=1 held {len(first['taskArns'])} task(s)"
    )
    assert first["taskArns"][0] in own, "first page names a task the cluster was not given"
    token = first.get("nextToken")
    assert token, f"first page of two tasks carries no nextToken: {sorted(first)!r}"

    pages = [first["taskArns"]]
    while token:
        assert len(pages) < 4, f"{len(pages)} pages for two tasks and the token keeps coming"
        page = ecs.list_tasks(cluster=cluster, maxResults=1, nextToken=token)
        assert len(page["taskArns"]) <= 1, (
            f"a continuation page held {len(page['taskArns'])} tasks with maxResults=1"
        )
        pages.append(page["taskArns"])
        token = page.get("nextToken")

    walked = [a for p in pages for a in p]
    assert len(walked) == len(set(walked)), f"a task appears on two pages: {len(walked)} entries"
    assert set(walked) == own, (
        f"pages hold {len(set(walked) & own)} of the 2 tasks and "
        f"{len(set(walked) - own)} other(s) across {len(pages)} page(s)"
    )
    assert pages[1] == [a for a in arns if a != pages[0][0]], (
        f"the page after the token does not hold the remaining task: {len(pages[1])} entry(ies)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
