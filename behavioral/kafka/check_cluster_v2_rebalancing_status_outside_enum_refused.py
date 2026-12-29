"""cluster-v2-rebalancing-status-outside-enum-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-v2-rebalancing-status-outside-enum-refused"
GROUP = "cluster-validation"
SERVICES = ["kafka"]

# Three subnet ids no account holds, as Express brokers take three: every request is refused.
_ABSENT = ["subnet-0c61d8f2a49e7b305", "subnet-0a3f97e15c2d64b18", "subnet-05b8e2d40f9a1c673"]
_SUBNETS_UNKNOWN = "One or more of the specified client subnets don’t exist."


def _remove(kafka, arn: str):
    """Delete a cluster that was wrongly created; NotFoundException means it is already gone."""

    def undo() -> None:
        try:
            kafka.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _create(ctx, kafka, name: str, status: str) -> tuple[int, str, str]:
    """(status, code, message) CreateClusterV2 returns for rebalancing ``status``."""
    try:
        made = kafka.create_cluster_v2(
            ClusterName=name,
            Provisioned={
                "KafkaVersion": "3.8.x",
                "NumberOfBrokerNodes": 3,
                "BrokerNodeGroupInfo": {"InstanceType": "express.m7g.large", "ClientSubnets": _ABSENT},
                "Rebalancing": {"Status": status},
            },
            Tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    ctx.on_cleanup(_remove(kafka, made["ClusterArn"]))
    raise AssertionError(f"CreateClusterV2 accepted rebalancing status {status!r}: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A provisioned cluster's rebalancing status other than ACTIVE or PAUSED, or PAUSED in lower case,
    is refused with AccessDeniedException; PAUSED itself gets past that check and is refused only for
    the client subnets, and no cluster of that name is left behind.
    """
    kafka = ctx.client("kafka")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-behav-msk-rebal-")
    refused = (403, "AccessDeniedException",
               f"User: {caller} is not authorized to perform: kafka:CreateClusterV2 on resource: *")

    for status in ("DISABLED", "paused"):
        got = _create(ctx, kafka, name, status)
        assert got == refused, f"rebalancing status {status!r} answered {got!r}, expected {refused!r}"

    control = _create(ctx, kafka, name, "PAUSED")
    expected = (400, "BadRequestException", _SUBNETS_UNKNOWN)
    assert control == expected, f"rebalancing status 'PAUSED' answered {control!r}, expected {expected!r}"

    names = [
        c["ClusterName"]
        for page in kafka.get_paginator("list_clusters_v2").paginate(ClusterNameFilter=name)
        for c in page["ClusterInfoList"]
    ]
    assert names == [], f"refused creates left clusters named {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
