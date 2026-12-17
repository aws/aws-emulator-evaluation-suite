"""describe-policies-pages-each-target-tracking-policy-with-its-cloudwatch-alarms."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-policies-pages-each-target-tracking-policy-with-its-cloudwatch-alarms"
GROUP = "alerting"
SERVICES = ["autoscaling", "cloudwatch"]

_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# Predefined metric type -> (EC2 metric the managed alarms watch, target value).
_POLICIES = {
    "ASGAverageCPUUtilization": ("CPUUtilization", 45.0),
    "ASGAverageNetworkIn": ("NetworkIn", 3000000.0),
    "ASGAverageNetworkOut": ("NetworkOut", 4000000.0),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what: str, timeout_s: float = 300):
    """Read until ``done(value)``; raise naming ``what`` and the last value when time runs out."""
    left = ctx.time_left()
    limit = min(timeout_s, left - 15) if left is not None else timeout_s
    deadline = time.monotonic() + max(limit, 5)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _launch_template(ctx) -> str:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _AMI, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    return name


def _groups_named(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _delete_group(ctx, asg, name: str) -> None:
    """Force-delete the group and wait until it no longer describes."""
    if not _groups_named(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(ctx, lambda: _groups_named(asg, name), lambda g: not g,
              f"group {name} to be deleted", timeout_s=900)


def _empty_group(ctx, template: str) -> str:
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        VPCZoneIdentifier=ctx.network().subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, asg, name))
    return name


def _alarms(cloudwatch, names: list[str]) -> dict:
    found = cloudwatch.describe_alarms(AlarmNames=names, AlarmTypes=["MetricAlarm"])
    return {a["AlarmName"]: a for a in found["MetricAlarms"]}


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:metrics",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """DescribePolicies with MaxRecords=1 hands out a NextToken that reaches every policy once,
    and each paged policy's alarms are CloudWatch alarms on its metric acting on its ARN.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_DescribePolicies.html
    """
    asg = ctx.client("autoscaling")
    cloudwatch = ctx.client("cloudwatch")

    template = _launch_template(ctx)
    group = _empty_group(ctx, template)

    created: dict[str, dict] = {}
    for metric_type, (_metric, target) in _POLICIES.items():
        policy = ctx.unique_name("sim2real-xsvc-tt-")
        answer = asg.put_scaling_policy(
            AutoScalingGroupName=group,
            PolicyName=policy,
            PolicyType="TargetTrackingScaling",
            TargetTrackingConfiguration={
                "PredefinedMetricSpecification": {"PredefinedMetricType": metric_type},
                "TargetValue": target,
            },
        )
        created[policy] = {
            "arn": answer["PolicyARN"],
            "alarms": sorted(a["AlarmName"] for a in answer["Alarms"]),
            "type": metric_type,
        }

    pages: list[list[dict]] = []
    token = None
    while True:
        kwargs = {"AutoScalingGroupName": group, "MaxRecords": 1}
        if token:
            kwargs["NextToken"] = token
        page = asg.describe_policies(**kwargs)
        pages.append(page["ScalingPolicies"])
        token = page.get("NextToken")
        if not token:
            break
        assert len(pages) <= 2 * len(_POLICIES), (
            f"paging did not end after {len(pages)} pages of MaxRecords=1 over "
            f"{len(_POLICIES)} policies"
        )

    sizes = [len(p) for p in pages]
    assert all(size <= 1 for size in sizes), f"MaxRecords=1 pages held {sizes!r} policies"
    paged = [p for page in pages for p in page]
    names = [p["PolicyName"] for p in paged]
    assert sorted(names) == sorted(created), (
        f"following NextToken returned policies {sorted(names)!r}, expected each of "
        f"{sorted(created)!r} exactly once"
    )

    for row in paged:
        mine = created[row["PolicyName"]]
        assert row["PolicyARN"] == mine["arn"], (
            f"policy {row['PolicyName']} pages with a different ARN than PutScalingPolicy returned"
        )
        listed = sorted(a["AlarmName"] for a in row["Alarms"])
        assert listed == mine["alarms"], (
            f"policy {row['PolicyName']} pages alarms {listed!r}, expected {mine['alarms']!r}"
        )
        metric = _POLICIES[mine["type"]][0]
        alarms = _wait_for(ctx, lambda n=listed: _alarms(cloudwatch, n),
                           lambda a, n=listed: sorted(a) == n,
                           f"CloudWatch to describe alarms {listed!r}")
        for alarm in alarms.values():
            assert alarm["AlarmActions"] == [mine["arn"]], (
                f"alarm {alarm['AlarmName']} acts on {alarm['AlarmActions']!r}, expected only "
                f"the ARN of policy {row['PolicyName']}"
            )
            assert (alarm["Namespace"], alarm["MetricName"]) == ("AWS/EC2", metric), (
                f"alarm {alarm['AlarmName']} watches {alarm['Namespace']}/{alarm['MetricName']}, "
                f"expected AWS/EC2/{metric}"
            )
            assert alarm["Dimensions"] == [{"Name": "AutoScalingGroupName", "Value": group}], (
                f"alarm {alarm['AlarmName']} watches {alarm['Dimensions']!r}, expected the group"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
