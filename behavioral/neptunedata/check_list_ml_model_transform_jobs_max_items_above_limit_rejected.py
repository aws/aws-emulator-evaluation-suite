"""list-ml-model-transform-jobs-max-items-above-limit-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-ml-model-transform-jobs-max-items-above-limit-rejected"
GROUP = "ml-validation"
SERVICES = ["neptunedata"]

_MAX_ITEMS = 1024


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """ListMLModelTransformJobs accepts maxItems at its documented ceiling of 1024 and refuses 1025
    with InvalidParameterException; a cluster that never ran a transform job lists no ids.

    Reference: https://docs.aws.amazon.com/neptune/latest/data-api/API_ListMLModelTransformJobs.html
    """
    graph = _graph_client(ctx, "db.t4g.medium")

    at_limit = graph.list_ml_model_transform_jobs(maxItems=_MAX_ITEMS)
    assert at_limit.get("ids") == [], f"maxItems={_MAX_ITEMS} listed {at_limit.get('ids')!r}"

    over = _MAX_ITEMS + 1
    code, message = _refusal(lambda: graph.list_ml_model_transform_jobs(maxItems=over))
    assert (code, message) == ("InvalidParameterException", f"Max allowed value of maxItems is {_MAX_ITEMS}"), (
        f"maxItems={over} was refused with {(code, message)!r}"
    )

    default_page = graph.list_ml_model_transform_jobs()
    assert default_page.get("ids") == [], f"the default page listed {default_page.get('ids')!r}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: {answer!r}")


def _graph_client(ctx, instance_class: str):
    """A neptunedata client on a private, IAM-authenticated cluster this check creates and deletes."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-npmlx-")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    group_id = ec2.create_security_group(
        GroupName=f"{name}-sg",
        Description="sim2real ml transform listing check",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=group_id: _drop_security_group(ec2, gid))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(8182)])

    neptune.create_db_subnet_group(
        DBSubnetGroupName=f"{name}-sn",
        DBSubnetGroupDescription="sim2real ml transform listing check",
        SubnetIds=net.private_subnet_ids,
        Tags=labels,
    )
    ctx.on_cleanup(lambda sn=f"{name}-sn": _drop_subnet_group(neptune, sn))

    neptune.create_db_cluster(
        DBClusterIdentifier=name,
        Engine="neptune",
        DBSubnetGroupName=f"{name}-sn",
        VpcSecurityGroupIds=[group_id],
        EnableIAMDatabaseAuthentication=True,
        StorageEncrypted=True,
        DeletionProtection=False,
        Tags=labels,
    )
    ctx.on_cleanup(lambda cid=name: _drop_cluster(neptune, cid))

    neptune.create_db_instance(
        DBInstanceIdentifier=f"{name}-w",
        DBClusterIdentifier=name,
        DBInstanceClass=instance_class,
        Engine="neptune",
        PubliclyAccessible=False,
        Tags=labels,
    )
    ctx.on_cleanup(lambda iid=f"{name}-w": _drop_instance(neptune, iid))

    deadline = time.monotonic() + min(1500, ctx.time_left() - 120)
    while True:
        state = neptune.describe_db_instances(DBInstanceIdentifier=f"{name}-w")["DBInstances"][0][
            "DBInstanceStatus"
        ]
        if state == "available":
            break
        if state in ("failed", "incompatible-network", "incompatible-parameters", "storage-full"):
            raise AssertionError(f"the writer instance reached status {state!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the writer instance never became available; last status {state!r}")
        time.sleep(2)

    cluster = neptune.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    return ctx.client(
        "neptunedata", endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}")
    )


def _until_gone(delete, describe, gone: str, busy: tuple, budget_s: float) -> None:
    """Issue ``delete`` once it is accepted, then poll ``describe`` until it answers ``gone``."""
    deadline = time.monotonic() + budget_s
    issued = False
    pause = 2.0
    while True:
        try:
            if not issued:
                delete()
                issued = True
            describe()
        except ClientError as exc:
            got = exc.response["Error"]["Code"]
            if got == gone:
                return
            if got not in busy:
                raise
        if time.monotonic() > deadline:
            raise TimeoutError(f"still present after {budget_s} s of teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_instance(neptune, iid: str) -> None:
    _until_gone(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=iid, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=iid),
        "DBInstanceNotFound", ("InvalidDBInstanceState",), 1200,
    )


def _drop_cluster(neptune, cid: str) -> None:
    _until_gone(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=cid, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=cid),
        "DBClusterNotFoundFault", ("InvalidDBClusterStateFault",), 600,
    )


def _drop_subnet_group(neptune, sn: str) -> None:
    _until_gone(
        lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=sn),
        lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=sn),
        "DBSubnetGroupNotFoundFault", ("InvalidDBSubnetGroupStateFault",), 300,
    )


def _drop_security_group(ec2, gid: str) -> None:
    _until_gone(
        lambda: ec2.delete_security_group(GroupId=gid),
        lambda: ec2.describe_security_groups(GroupIds=[gid]),
        "InvalidGroup.NotFound", ("DependencyViolation",), 300,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
