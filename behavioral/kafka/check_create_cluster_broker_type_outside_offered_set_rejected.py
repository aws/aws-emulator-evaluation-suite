"""create-cluster-broker-type-outside-offered-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-broker-type-outside-offered-set-rejected"
GROUP = "cluster-provisioning"
SERVICES = ["kafka"]

_TYPE_PREFIX = "Unsupported InstanceType specified. Valid values: ["
_NO_SUCH_GROUP = "One or more of the specified security groups don’t exist."
# A well-formed security group id no account holds: MSK checks it only after the broker type,
# so a request that names it is refused before anything is provisioned.
_ABSENT_GROUP = "sg-00000000000000000"
_UNOFFERED = ("kafka.m5.medium", "kafka.t3.medium")
_OFFERED = ("kafka.t3.small", "kafka.m7g.large", "kafka.m5.large")
_SIZES = ("12xlarge", "16xlarge", "2xlarge", "4xlarge", "8xlarge", "large", "xlarge")
# The t3, m5 and m7g Standard types and the m7g Express types are offered in every Region MSK
# serves, so the refusal names each of them.
_STABLE = frozenset(
    ["kafka.t3.small"]
    + [f"kafka.m5.{s}" for s in _SIZES + ("24xlarge",)]
    + [f"kafka.m7g.{s}" for s in _SIZES]
    + [f"express.m7g.{s}" for s in _SIZES]
)
# The m8g Standard and Express types are offered Region by Region, so the refusal may also name
# any of these and no other type.
_REGIONAL = frozenset(f"{kind}.m8g.{s}" for kind in ("kafka", "express") for s in _SIZES + ("24xlarge",))


def _refusal(fn):
    """(code, message, invalidParameter) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("InvalidParameter")
    raise AssertionError(f"CreateCluster was expected to be refused but returned {result!r}")


def _clusters_named(msk, name):
    """Clusters whose name is exactly ``name``, paged to the end."""
    found, token = [], None
    while True:
        page = msk.list_clusters_v2(ClusterNameFilter=name, **({"NextToken": token} if token else {}))
        found += [c for c in page["ClusterInfoList"] if c["ClusterName"] == name]
        token = page.get("NextToken")
        if not token:
            return found


def _remove_named(ctx, msk, name):
    """Delete any cluster a refused request left under ``name`` and wait until it is gone."""
    left = ctx.time_left()
    deadline = time.monotonic() + (1500.0 if left is None else max(60.0, left - 30.0))
    pause = 2.0
    while True:
        live = _clusters_named(msk, name)
        if not live:
            return
        for c in live:
            if c["State"] not in ("CREATING", "DELETING"):
                try:
                    msk.delete_cluster(ClusterArn=c["ClusterArn"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "NotFoundException":
                        raise
        if time.monotonic() > deadline:
            raise AssertionError(f"a cluster named by a refused request is still listed: {live!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _create(msk, name, instance_type, subnets):
    return lambda: msk.create_cluster(
        ClusterName=name,
        KafkaVersion="3.9.x",
        NumberOfBrokerNodes=2,
        BrokerNodeGroupInfo={
            "InstanceType": instance_type,
            "ClientSubnets": subnets,
            "SecurityGroups": [_ABSENT_GROUP],
            "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
        },
        Tags={"sim2real": CHECK},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a broker type MSK does not offer with BadRequestException naming the
    offered set, which holds t3, m7g and m5 types alike; an offered type passes that check and the
    request is refused on the next field instead, and no refused request leaves a cluster."""
    msk = ctx.client("kafka")
    net = ctx.network()
    zones = list(net.availability_zones)
    assert len(zones) >= 2, f"the network spans {len(zones)} availability zone(s); two are needed"
    subnets = [net.subnets[z] for z in zones[:2]]

    names = {}
    for instance_type in _UNOFFERED + _OFFERED:
        name = ctx.unique_name("sim2real-behav-brokertype-")
        names[instance_type] = name
        ctx.on_cleanup(lambda n=name: _remove_named(ctx, msk, n))

    # Positive control: an offered type clears the broker-type check, so the refusal moves on to
    # the security group, the field MSK validates after it.
    for instance_type in _OFFERED:
        got = _refusal(_create(msk, names[instance_type], instance_type, subnets))
        expected = ("BadRequestException", _NO_SUCH_GROUP, "brokerNodeGroupInfo")
        assert got == expected, f"offered type {instance_type!r} was refused as {got!r}, expected {expected!r}"

    listed = {}
    for instance_type in _UNOFFERED:
        code, message, field = _refusal(_create(msk, names[instance_type], instance_type, subnets))
        assert field == "instanceType", f"unoffered type {instance_type!r} was refused on {field!r}"
        assert message.startswith(_TYPE_PREFIX) and message.endswith("]"), (
            f"refusal of {instance_type!r} does not name the offered types: {message!r}"
        )
        regional = sorted(_REGIONAL & set(message[len(_TYPE_PREFIX):-1].split(", ")))
        expected = ("BadRequestException", _TYPE_PREFIX + ", ".join(sorted(_STABLE | set(regional))) + "]")
        assert (code, message) == expected, (
            f"unoffered type {instance_type!r} was refused as {(code, message)!r}, expected {expected!r}"
        )
        listed[instance_type] = regional

    first, second = (listed[t] for t in _UNOFFERED)
    assert first == second, f"the offered set depends on the refused type: {first!r} vs {second!r}"

    leftovers = {t: _clusters_named(msk, n) for t, n in names.items()}
    created = {t: [c["State"] for c in found] for t, found in leftovers.items() if found}
    assert not created, f"refused CreateCluster requests left clusters behind: {created!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
