"""parameter-group-of-another-engine-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-of-another-engine-rejected"
GROUP = "cluster-create-rules"
SERVICES = ["memorydb"]

_NODE = "db.t4g.small"
_VALKEY_GROUP = "default.memorydb-valkey7"
_REDIS_GROUP = "default.memorydb-redis7"

def _refused_with(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; raises itself when ``call`` succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"request accepted where a refusal was expected: {result!r}")


def _cluster_absent(mdb, name: str) -> bool:
    try:
        mdb.describe_clusters(ClusterName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
            return True
        raise
    return False


def _delete_cluster_if_made(ctx, mdb, name: str) -> None:
    """Remove a cluster an over-permissive target accepted, waiting until it is gone."""
    if _cluster_absent(mdb, name):
        return
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 1500.0) - 30.0)
    while True:
        try:
            mdb.delete_cluster(ClusterName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundFault":
                return
            if code != "InvalidClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while not _cluster_absent(mdb, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still described when its cleanup ran out of time")
        time.sleep(2)


def _delete_subnet_group(mdb, name: str) -> None:
    try:
        mdb.delete_subnet_group(SubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a parameter group whose family belongs to the other engine, in both
    directions, and makes no cluster; each engine with its own family reaches the ACL lookup.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/parametergroups.redis.html
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbfam-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]
    missing_acl = f"{name}-noacl"

    mdb.create_subnet_group(
        SubnetGroupName=name,
        Description="sim2real engine and family pairing",
        SubnetIds=net.subnet_ids,
        Tags=labels,
    )
    ctx.on_cleanup(lambda n=name: _delete_subnet_group(mdb, n))
    ctx.on_cleanup(lambda n=name: _delete_cluster_if_made(ctx, mdb, n))

    def attempt(**extra):
        request = {
            "ClusterName": name,
            "NodeType": _NODE,
            "NumShards": 1,
            "NumReplicasPerShard": 0,
            "ACLName": missing_acl,
            "SubnetGroupName": name,
            "SecurityGroupIds": [net.security_group_id],
            "Tags": labels,
            **extra,
        }
        return lambda: mdb.create_cluster(**request)

    acl_stop = ("ACLNotFoundFault", f"ACL {missing_acl} not found")

    valkey_on_redis = _refused_with(attempt(Engine="valkey", ParameterGroupName=_REDIS_GROUP))
    assert valkey_on_redis == (
        "InvalidParameterCombinationException",
        "durable_redis parameter group is not applicable to engine durable_valkey",
    ), f"engine valkey with {_REDIS_GROUP} was answered {valkey_on_redis!r}"

    redis_on_valkey = _refused_with(attempt(Engine="redis", ParameterGroupName=_VALKEY_GROUP))
    assert redis_on_valkey == (
        "InvalidParameterCombinationException",
        "durable_valkey parameter group is not applicable to engine durable_redis",
    ), f"engine redis with {_VALKEY_GROUP} was answered {redis_on_valkey!r}"

    absent = _cluster_absent(mdb, name)
    assert absent, f"cluster {name} is described after two refused creates"

    valkey_own = _refused_with(attempt(Engine="valkey", ParameterGroupName=_VALKEY_GROUP))
    assert valkey_own == acl_stop, f"engine valkey with {_VALKEY_GROUP} was answered {valkey_own!r}"
    redis_own = _refused_with(attempt(Engine="redis", ParameterGroupName=_REDIS_GROUP))
    assert redis_own == acl_stop, f"engine redis with {_REDIS_GROUP} was answered {redis_own!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
