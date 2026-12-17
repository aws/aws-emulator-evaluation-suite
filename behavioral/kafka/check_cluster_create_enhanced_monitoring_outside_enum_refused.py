"""cluster-create-enhanced-monitoring-outside-enum-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-create-enhanced-monitoring-outside-enum-refused"
GROUP = "cluster-validation"
SERVICES = ["kafka"]

_ABSENT_SUBNETS = ["subnet-07b3e5a1c9d24f681", "subnet-0d91f6c2a4e83b507"]
_SUBNET_MESSAGE = "One or more of the specified client subnets don’t exist."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure other than ``not_found`` raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(ctx, kafka, name: str, level: str) -> tuple[int, str, str]:
    """(status, code, message) CreateCluster answers for ``level``; a created cluster is removed."""
    try:
        made = kafka.create_cluster(
            ClusterName=name,
            KafkaVersion="3.8.x",
            NumberOfBrokerNodes=2,
            BrokerNodeGroupInfo={"InstanceType": "kafka.m5.large", "ClientSubnets": _ABSENT_SUBNETS},
            EnhancedMonitoring=level,
            Tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    arn = made["ClusterArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: kafka.delete_cluster(ClusterArn=a), "NotFoundException"))
    raise AssertionError(f"CreateCluster accepted monitoring level {level!r}: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A monitoring level outside DEFAULT, PER_BROKER, PER_TOPIC_PER_BROKER and PER_TOPIC_PER_PARTITION,
    or a real one in lower case, is refused before any other check; a legal level gets past that check
    and is refused only for the subnets.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters.html
    """
    kafka = ctx.client("kafka")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    denied = f"User: {caller} is not authorized to perform: kafka:CreateCluster on resource: *"
    name = ctx.unique_name("sim2real-behav-msk-em-")

    for level in ("PER_CLUSTER", "per_broker"):
        got = _refusal(ctx, kafka, name, level)
        assert got == (403, "AccessDeniedException", denied), (
            f"monitoring level {level!r} answered {got!r}, expected {(403, 'AccessDeniedException', denied)!r}"
        )

    control = _refusal(ctx, kafka, name, "PER_TOPIC_PER_PARTITION")
    assert control == (400, "BadRequestException", _SUBNET_MESSAGE), (
        f"the legal level PER_TOPIC_PER_PARTITION answered {control!r}, "
        f"expected {(400, 'BadRequestException', _SUBNET_MESSAGE)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
