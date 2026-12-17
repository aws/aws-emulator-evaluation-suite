"""create-deployment-without-ec2-options-inherits-group-processes-to-suspend."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-without-ec2-options-inherits-group-processes-to-suspend"
GROUP = "auto-scaling-processes"
SERVICES = ["autoscaling", "codedeploy"]

_PROCESSES = ["Terminate", "AZRebalance"]
_ENDED = {"Succeeded", "Failed", "Stopped"}


def _revision(ctx) -> dict:
    """A minimal in-place bundle in the check's own bucket."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-rev-")
    # CreateBucket refuses a LocationConstraint naming us-east-1, the default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )

    def drop_bucket() -> None:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
        for obj in listed:
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    s3.put_object(Bucket=bucket, Key="bundle.zip", Body=bundle.getvalue())
    return {
        "revisionType": "S3",
        "s3Location": {"bucket": bucket, "key": "bundle.zip", "bundleType": "zip"},
    }


_ASG_ACTIONS = [
    "autoscaling:PutLifecycleHook",
    "autoscaling:DeleteLifecycleHook",
    "autoscaling:CompleteLifecycleAction",
    "autoscaling:RecordLifecycleActionHeartbeat",
    "autoscaling:SuspendProcesses",
    "autoscaling:ResumeProcesses",
]
_READ_ACTIONS = [
    "autoscaling:DescribeAutoScalingGroups",
    "autoscaling:DescribeAutoScalingInstances",
    "autoscaling:DescribeLifecycleHooks",
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "tag:GetResources",
]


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


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok`` holds on its result; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(1.0)


def _service_role(ctx) -> str:
    """A role CodeDeploy assumes, allowed to manage Auto Scaling lifecycle hooks and processes."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cdrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codedeploy.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # CodeDeploy checks these actions against every resource, so they cannot be scoped to one group.
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ASG_ACTIONS + _READ_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="hooks", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="hooks"), "NoSuchEntity")
    )
    return arn


def _empty_asg(ctx, asg_name: str, cidr_octet: int) -> None:
    """An Auto Scaling group of capacity zero in a subnet of the check's own VPC."""
    ec2 = ctx.client("ec2")
    autoscaling = ctx.client("autoscaling")
    label = [{"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": label}]

    vpc = ec2.create_vpc(
        CidrBlock=f"10.{cidr_octet}.0.0/24", TagSpecifications=spec("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock=f"10.{cidr_octet}.0.0/26",
        AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=spec("launch-template"),
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=asg_name,
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )

    def drop_group() -> None:
        def present():
            return autoscaling.describe_auto_scaling_groups(
                AutoScalingGroupNames=[asg_name]
            )["AutoScalingGroups"]

        if present():
            autoscaling.delete_auto_scaling_group(AutoScalingGroupName=asg_name, ForceDelete=True)
        _until(present, lambda groups: not groups, f"deletion of {asg_name}", budget_s=180.0)

    ctx.on_cleanup(drop_group)


def _deployment_group(ctx, app: str, name: str, role_arn: str, **extra) -> None:
    """Create the deployment group, waiting out the role's propagation with a bounded retry."""
    cd = ctx.client("codedeploy")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=name, serviceRoleArn=role_arn, **extra
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by CodeDeploy for some seconds.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))






def _finished(ctx, deployment_id: str) -> dict:
    """The deployment once it has reached a terminal status."""
    cd = ctx.client("codedeploy")
    return _until(
        lambda: cd.get_deployment(deploymentId=deployment_id)["deploymentInfo"],
        lambda info: info["status"] in _ENDED,
        f"the deployment reaching one of {sorted(_ENDED)}",
        budget_s=max(30.0, min(300.0, (ctx.time_left() or 900.0) - 120.0)),
    )


def _suspended(ctx, deployment_id: str) -> list:
    """The process list a deployment records in its ec2DeploymentOptions."""
    info = ctx.client("codedeploy").get_deployment(deploymentId=deployment_id)["deploymentInfo"]
    return info["ec2DeploymentOptions"]["autoScalingGroupProcessesToSuspend"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment created without ec2DeploymentOptions takes its deployment group's Auto Scaling
    processes to suspend; one passing an empty list suspends none, and the group's setting is unchanged.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling-suspend-processes.html
    """
    cd = ctx.client("codedeploy")
    autoscaling = ctx.client("autoscaling")
    asg_name = ctx.unique_name("sim2real-xsvc-asg-")
    role_arn = _service_role(ctx)
    _empty_asg(ctx, asg_name, 74)
    revision = _revision(ctx)

    app = ctx.unique_name("sim2real-xsvc-app-")
    cd.create_application(applicationName=app, computePlatform="Server")
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"
    ))
    dg = ctx.unique_name("sim2real-xsvc-dg-")
    _deployment_group(
        ctx, app, dg, role_arn,
        autoScalingGroups=[asg_name],
        ec2DeploymentOptions={"autoScalingGroupProcessesToSuspend": _PROCESSES},
    )

    inherited = cd.create_deployment(
        applicationName=app, deploymentGroupName=dg, revision=revision
    )["deploymentId"]
    assert sorted(_suspended(ctx, inherited)) == sorted(_PROCESSES), (
        f"a deployment without ec2DeploymentOptions records {_suspended(ctx, inherited)!r}, "
        f"expected the deployment group's {_PROCESSES!r}"
    )
    _finished(ctx, inherited)

    cleared = cd.create_deployment(
        applicationName=app,
        deploymentGroupName=dg,
        revision=revision,
        ec2DeploymentOptions={"autoScalingGroupProcessesToSuspend": []},
    )["deploymentId"]
    assert _suspended(ctx, cleared) == [], (
        f"a deployment passing an empty process list records {_suspended(ctx, cleared)!r}, "
        f"expected no processes"
    )
    _finished(ctx, cleared)

    group = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)["deploymentGroupInfo"]
    kept = group["ec2DeploymentOptions"]["autoScalingGroupProcessesToSuspend"]
    assert sorted(kept) == sorted(_PROCESSES), (
        f"overriding one deployment changed the group's processes to suspend to {kept!r}"
    )
    assert sorted(_suspended(ctx, inherited)) == sorted(_PROCESSES), (
        f"the first deployment's process list changed to {_suspended(ctx, inherited)!r}"
    )
    left = autoscaling.describe_auto_scaling_groups(
        AutoScalingGroupNames=[asg_name]
    )["AutoScalingGroups"][0]["SuspendedProcesses"]
    assert left == [], (
        f"processes stay suspended on the Auto Scaling group after both deployments ended: "
        f"{[p['ProcessName'] for p in left]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
