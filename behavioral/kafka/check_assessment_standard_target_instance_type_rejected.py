"""assessment-standard-target-instance-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "assessment-standard-target-instance-type-rejected"
GROUP = "assessments"
SERVICES = ["kafka"]

_KAFKA_VERSION = "3.9.x"
_BROKERS = "kafka.m7g.large"
_EXPRESS = "express.m7g.large"


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with. An unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_s(ctx, floor_s: float, ceiling_s: float) -> float:
    """A wait bounded by what the runner has left (less a margin), between floor and ceiling."""
    left = ctx.time_left()
    left = ceiling_s if left is None else left - 120
    return max(floor_s, min(ceiling_s, left))


def _until(read, ok, wait_s: float, label: str):
    """Read, and keep reading with a backoff from 2 s to 60 s, until ``ok`` holds."""
    deadline = time.monotonic() + wait_s
    delay = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {seen!r} after {wait_s:.0f}s")
        time.sleep(delay)
        delay = min(60.0, delay * 2)


def _not_found(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _assessment_arns(kafka, cluster_arn: str) -> list[str]:
    arns, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = kafka.list_assessments(ClusterArn=cluster_arn, MaxResults=10, **kw)
        arns += [a["AssessmentArn"] for a in page.get("Assessments", [])]
        token = page.get("NextToken")
        if not token:
            return arns


def _broker_group(ctx, ec2, vpc_id: str) -> str:
    name = ctx.unique_name("sim2real-msk-target-")
    group_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real brokers, no inbound rules",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}],
    )["GroupId"]

    def _remove():
        # Broker interfaces may linger a moment after the cluster is gone.
        delay = 2.0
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
            time.sleep(delay)
            delay = min(60.0, delay * 2)

    ctx.on_cleanup(_remove)
    return group_id


def _standard_cluster(ctx, kafka, subnet_ids, group_id: str) -> str:
    cluster_arn = kafka.create_cluster(
        ClusterName=ctx.unique_name("sim2real-msk-target-"),
        KafkaVersion=_KAFKA_VERSION,
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": _BROKERS,
            "ClientSubnets": subnet_ids,
            "SecurityGroups": [group_id],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )["ClusterArn"]

    def _remove():
        state = _until(lambda: kafka.describe_cluster(ClusterArn=cluster_arn)["ClusterInfo"]["State"],
                       lambda s: s not in ("CREATING", "UPDATING"), _wait_s(ctx, 300, 2400),
                       "cluster settled before delete")
        if state != "DELETING":
            kafka.delete_cluster(ClusterArn=cluster_arn)
        _until(lambda: _not_found(lambda: kafka.describe_cluster(ClusterArn=cluster_arn)),
               bool, _wait_s(ctx, 300, 1800), "cluster deleted")

    ctx.on_cleanup(_remove)
    return cluster_arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A broker-type assessment names an Express instance type as its target: a Standard type is
    refused and creates nothing, while the Express type on the same cluster is accepted and listed.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-assessments.html
    """
    kafka = ctx.client("kafka")
    ec2 = ctx.client("ec2")
    net = ctx.network(private=True)
    subnet_ids = net.private_subnet_ids[:2]
    assert len(subnet_ids) == 2, f"need two private subnets in two zones, got {subnet_ids!r}"

    group_id = _broker_group(ctx, ec2, net.vpc_id)
    cluster_arn = _standard_cluster(ctx, kafka, subnet_ids, group_id)
    state = _until(lambda: kafka.describe_cluster(ClusterArn=cluster_arn)["ClusterInfo"]["State"],
                   lambda s: s != "CREATING", _wait_s(ctx, 600, 3000), "cluster left CREATING")
    assert state == "ACTIVE", f"cluster reached {state!r} rather than ACTIVE"

    code, message = _error(lambda: kafka.create_assessment(
        ClusterArn=cluster_arn,
        AssessmentType="UPDATE_BROKER_TYPE",
        AssessmentParameters={"TargetInstanceType": _BROKERS},
        Tags={"sim2real": CHECK},
    ))
    assert code == "BadRequestException", f"a Standard target type was refused with {code!r}"
    assert message == "The targetInstanceType value is not valid.", f"refusal message {message!r}"
    before = _assessment_arns(kafka, cluster_arn)
    assert before == [], f"the refused request left assessments behind: {len(before)} listed"

    accepted = kafka.create_assessment(
        ClusterArn=cluster_arn,
        AssessmentType="UPDATE_BROKER_TYPE",
        AssessmentParameters={"TargetInstanceType": _EXPRESS},
        Tags={"sim2real": CHECK},
    )
    arn = accepted["AssessmentArn"]

    def _remove_assessment(a=arn):
        _until(lambda: kafka.describe_assessment(ClusterArn=cluster_arn, AssessmentArn=a)["Status"],
               lambda s: s != "IN_PROGRESS", _wait_s(ctx, 120, 600), "assessment scan stopped")
        try:
            kafka.delete_assessment(ClusterArn=cluster_arn, AssessmentArn=a)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_remove_assessment)
    assert accepted["ClusterArn"] == cluster_arn, f"accepted request names {accepted['ClusterArn']!r}"
    listed = _until(lambda: _assessment_arns(kafka, cluster_arn), lambda a: arn in a, 120,
                    "accepted assessment listed")
    assert listed == [arn], f"expected only the accepted assessment listed, got {len(listed)} rows"
    described = kafka.describe_assessment(ClusterArn=cluster_arn, AssessmentArn=arn)
    assert described["AssessmentParameters"].get("TargetInstanceType") == _EXPRESS, (
        f"accepted assessment's parameters read {described['AssessmentParameters']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
