"""cluster-v2-storage-mode-outside-enum-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cluster-v2-storage-mode-outside-enum-refused"
GROUP = "cluster-validation"
SERVICES = ["kafka"]

_GHOST_SUBNETS = ["subnet-0a6c28e4f1b97d350", "subnet-03f5d7b9e2a16c84d"]
_NO_SUBNETS = "One or more of the specified client subnets don’t exist."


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


def _answer(ctx, kafka, name: str, mode: str) -> tuple[int, str, str]:
    """The (status, code, message) refusing a v2 provisioned create in storage ``mode``."""
    try:
        out = kafka.create_cluster_v2(
            ClusterName=name,
            Provisioned={
                "KafkaVersion": "3.8.x",
                "NumberOfBrokerNodes": 2,
                "BrokerNodeGroupInfo": {
                    "InstanceType": "kafka.m5.large",
                    "ClientSubnets": _GHOST_SUBNETS,
                    "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 10}},
                },
                "StorageMode": mode,
            },
            Tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    arn = out["ClusterArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: kafka.delete_cluster(ClusterArn=a), "NotFoundException"))
    raise AssertionError(f"CreateClusterV2 accepted storage mode {mode!r}: {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A v2 provisioned create whose storage mode is neither LOCAL nor TIERED, or TIERED in lower case,
    is refused ahead of its subnets, while TIERED passes that check and is refused only for the subnets.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-create-cluster-tiered-storage-cli.html
    """
    kafka = ctx.client("kafka")
    principal = ctx.client("sts").get_caller_identity()["Arn"]
    name = ctx.unique_name("sim2real-behav-msk-sm-")

    want = (403, "AccessDeniedException",
            f"User: {principal} is not authorized to perform: kafka:CreateClusterV2 on resource: *")
    for mode in ("ARCHIVE", "tiered"):
        bad = _answer(ctx, kafka, name, mode)
        assert bad == want, f"storage mode {mode!r} answered {bad!r}, expected {want!r}"

    tiered = _answer(ctx, kafka, name, "TIERED")
    assert tiered == (400, "BadRequestException", _NO_SUBNETS), (
        f"storage mode 'TIERED' answered {tiered!r}, expected {(400, 'BadRequestException', _NO_SUBNETS)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
