"""cluster-create-client-broker-encryption-outside-enum-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-create-client-broker-encryption-outside-enum-refused"
GROUP = "cluster-validation"
SERVICES = ["kafka"]

# Subnet ids no account holds: every request is refused, so no cluster is ever provisioned.
_MISSING_SUBNETS = ["subnet-0e5a92c71f3b48d06", "subnet-07d14b8e6a2c95f31"]
_NO_SUBNETS = "One or more of the specified client subnets don’t exist."


def _drop(kafka, arn: str):
    """Delete a cluster that was wrongly accepted; a cluster already gone is fine."""

    def undo() -> None:
        try:
            kafka.delete_cluster(ClusterArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _answer(ctx, kafka, name: str, client_broker: str) -> tuple[int, str, str]:
    """(status, code, message) of a CreateCluster asking for ``client_broker`` encryption."""
    try:
        made = kafka.create_cluster(
            ClusterName=name,
            KafkaVersion="3.8.x",
            NumberOfBrokerNodes=2,
            BrokerNodeGroupInfo={"InstanceType": "kafka.m5.large", "ClientSubnets": _MISSING_SUBNETS},
            EncryptionInfo={"EncryptionInTransit": {"ClientBroker": client_broker, "InCluster": True}},
            Tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    ctx.on_cleanup(_drop(kafka, made["ClusterArn"]))
    raise AssertionError(f"CreateCluster accepted client-broker setting {client_broker!r}: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Client-broker encryption outside TLS, TLS_PLAINTEXT and PLAINTEXT, or a legal value in lower
    case, is refused with AccessDeniedException before the subnets are looked at; TLS gets past that
    check and is refused only for the subnets, and no cluster of that name exists afterwards.
    """
    kafka = ctx.client("kafka")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-behav-msk-cbenc-")
    denied = (403, "AccessDeniedException",
              f"User: {caller} is not authorized to perform: kafka:CreateCluster on resource: *")

    for value in ("SSL", "tls"):
        got = _answer(ctx, kafka, name, value)
        assert got == denied, f"client-broker {value!r} answered {got!r}, expected {denied!r}"

    legal = _answer(ctx, kafka, name, "TLS")
    expected = (400, "BadRequestException", _NO_SUBNETS)
    assert legal == expected, f"client-broker 'TLS' answered {legal!r}, expected {expected!r}"

    listed = [
        c["ClusterName"]
        for page in kafka.get_paginator("list_clusters_v2").paginate(ClusterNameFilter=name)
        for c in page["ClusterInfoList"]
    ]
    assert listed == [], f"a refused create still left clusters named {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
