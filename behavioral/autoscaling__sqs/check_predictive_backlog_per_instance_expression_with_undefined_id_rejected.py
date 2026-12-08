"""predictive-backlog-per-instance-expression-with-undefined-id-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "predictive-backlog-per-instance-expression-with-undefined-id-rejected"
GROUP = "predictive-scaling-metric-math"
SERVICES = ["autoscaling", "sqs"]

_LABEL = {"Key": "sim2real", "Value": "predictive-queue-backlog"}
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _remaining(ctx, ceiling_s):
    """The smaller of ``ceiling_s`` and the runner's remaining time, less a short margin."""
    left = ctx.time_left()
    return ceiling_s if left is None else max(1.0, min(ceiling_s, left - 10.0))


def _undo(action, *missing):
    """Cleanup calling ``action``; it returns quietly only on the resource's not-found codes."""

    def call():
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(call):
    """The ``(code, message)`` a refused call raised; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _empty_group(ctx, ec2, asg):
    """An Auto Scaling group of capacity zero in a subnet of a VPC made for it."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the Region reports no available zone"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.88.6.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_LABEL]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.88.6.0/27", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_LABEL]}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                         "InvalidSubnetID.NotFound"))
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-pred-lt-"),
        LaunchTemplateData={"ImageId": image_id, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_LABEL]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                         "InvalidLaunchTemplateId.NotFound"))
    name = ctx.unique_name("sim2real-xsvc-pred-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id, Tags=[{**_LABEL, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _remove_group(ctx, asg, name))
    return name


def _remove_group(ctx, asg, name):
    """Force-delete the group, then poll until it is no longer described."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    give_up = time.monotonic() + _remaining(ctx, 300.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > give_up:
            raise AssertionError(f"group {name} is still described after its delete")
        time.sleep(2)


def _queue_metric(query_id, queue_name):
    """A query for the queue's visible-message count, feeding the expression."""
    return {"Id": query_id, "ReturnData": False, "MetricStat": {
        "Stat": "Sum", "Metric": {
            "Namespace": "AWS/SQS", "MetricName": "ApproximateNumberOfMessagesVisible",
            "Dimensions": [{"Name": "QueueName", "Value": queue_name}]}}}


def _backlog_config(queue_name, group, expression):
    """A forecast-only predictive configuration whose scaling metric is ``expression``."""
    in_service = {"Id": "running_capacity", "ReturnData": False, "MetricStat": {
        "Stat": "Sum", "Metric": {
            "Namespace": "AWS/AutoScaling", "MetricName": "GroupInServiceInstances",
            "Dimensions": [{"Name": "AutoScalingGroupName", "Value": group}]}}}
    load = _queue_metric("load_metric", queue_name)
    load["ReturnData"] = True
    return {"Mode": "ForecastOnly", "MetricSpecifications": [{
        "TargetValue": 100.0,
        "CustomizedScalingMetricSpecification": {"MetricDataQueries": [
            _queue_metric("queue_size", queue_name), in_service,
            {"Id": "backlog_per_instance", "Expression": expression, "ReturnData": True}]},
        "CustomizedLoadMetricSpecification": {"MetricDataQueries": [load]},
    }]}


def _stored(asg, group, policy):
    """The group's policies named ``policy``, as DescribePolicies returns them."""
    return asg.describe_policies(AutoScalingGroupName=group,
                                 PolicyNames=[policy])["ScalingPolicies"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A predictive policy may scale on queue backlog per instance computed by an expression over
    its own query Ids; an expression naming an Id no query defines is refused and not stored.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/using-math-expression-examples.html
    """
    sqs = ctx.client("sqs")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")

    queue_name = ctx.unique_name("sim2real-xsvc-pred-q-")
    queue_url = sqs.create_queue(QueueName=queue_name,
                                 tags={_LABEL["Key"]: _LABEL["Value"]})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=queue_url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    group = _empty_group(ctx, ec2, asg)

    # Positive control: the documented backlog-per-instance expression is accepted.
    answer = asg.put_scaling_policy(
        AutoScalingGroupName=group, PolicyName="queue-backlog", PolicyType="PredictiveScaling",
        PredictiveScalingConfiguration=_backlog_config(
            queue_name, group, "queue_size / running_capacity"))
    assert answer.get("Alarms") == [], (
        f"a predictive policy creates no alarms, the response lists {answer.get('Alarms')!r}")
    assert answer["PolicyARN"].endswith(
        f":autoScalingGroupName/{group}:policyName/queue-backlog"), (
        "the policy ARN should end with the group and policy names")

    kept = _stored(asg, group, "queue-backlog")
    assert len(kept) == 1, f"DescribePolicies should list the accepted policy once: {len(kept)}"
    spec = kept[0]["PredictiveScalingConfiguration"]["MetricSpecifications"][0]
    queries = spec["CustomizedScalingMetricSpecification"]["MetricDataQueries"]
    assert [q["Id"] for q in queries] == ["queue_size", "running_capacity",
                                          "backlog_per_instance"], (
        f"the stored scaling queries keep their Ids in order: {[q['Id'] for q in queries]!r}")
    assert queries[2].get("Expression") == "queue_size / running_capacity", (
        f"the stored expression changed: {queries[2].get('Expression')!r}")
    assert queries[0]["MetricStat"]["Metric"]["Dimensions"] == [
        {"Name": "QueueName", "Value": queue_name}], (
        "the stored queue-size query should name the queue it was given")

    got = _refused(lambda: asg.put_scaling_policy(
        AutoScalingGroupName=group, PolicyName="queue-backlog-typo",
        PolicyType="PredictiveScaling",
        PredictiveScalingConfiguration=_backlog_config(
            queue_name, group, "queue_size / instance_count")))
    expected = ("ValidationError",
                "The MetricDataQuery object for the customized scaling metric has a problem or "
                "incorrect syntax. Verify that the object is valid by using the CloudWatch "
                "GetMetricData API to investigate the issue and try again.")
    assert got == expected, f"an undefined Id in the expression should be refused: {got!r}"
    assert _stored(asg, group, "queue-backlog-typo") == [], (
        "the refused policy must not be stored")

    # The accepted policy is untouched by the refused one.
    again = _stored(asg, group, "queue-backlog")
    assert again == kept, "the accepted policy changed after a refused put of another policy"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
