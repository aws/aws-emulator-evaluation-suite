"""ml-job-unknown-id-rejected-by-get-and-cancel."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-job-unknown-id-rejected-by-get-and-cancel"
GROUP = "ml-job-lookup"
SERVICES = ["neptunedata"]

_INSTANCE_WAIT_S = 1500
_NOT_FOUND = "MLResourceNotFoundException"
_NOT_FOUND_TEXT = "Invalid ID provided. Please check whether a resource with the given ID exists."


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
    "net:private", "plane:data",
)
def run(ctx) -> None:
    """Neptune ML refuses a job id no job has with a 404 MLResourceNotFoundException and its exact
    message, alike for data-processing get and cancel, transform get and training get, while the
    data-processing job list answers and never gains the refused id."""
    graph = _private_graph(ctx)
    ghost = ctx.unique_name("sim2real-ml-ghost-")

    before = graph.list_ml_data_processing_jobs()
    assert isinstance(before.get("ids"), list), f"job list carried no ids list: {before!r}"
    assert ghost not in before["ids"], f"a never-started job id is already listed: {before['ids']!r}"

    lookups = {
        "GetMLDataProcessingJob": lambda: graph.get_ml_data_processing_job(id=ghost),
        "CancelMLDataProcessingJob": lambda: graph.cancel_ml_data_processing_job(id=ghost),
        "GetMLModelTransformJob": lambda: graph.get_ml_model_transform_job(id=ghost),
        "GetMLModelTrainingJob": lambda: graph.get_ml_model_training_job(id=ghost),
    }
    for operation, call in lookups.items():
        status, code, message = _refusal(operation, call)
        assert (status, code) == (404, _NOT_FOUND), (
            f"{operation} on an unknown id answered HTTP {status!r} {code!r}, "
            f"expected 404 {_NOT_FOUND!r}"
        )
        assert message == _NOT_FOUND_TEXT, (
            f"{operation} on an unknown id said {message!r}, expected {_NOT_FOUND_TEXT!r}"
        )

    after = graph.list_ml_data_processing_jobs()
    assert ghost not in after.get("ids", []), (
        f"the refused cancel left the unknown id in the job list: {after.get('ids')!r}"
    )


def _refusal(operation, call):
    """HTTP status, error code and message of a call that must be refused; success raises."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status, err.get("Code"), err.get("Message")
    raise AssertionError(f"{operation} accepted an id no job has and returned {answer!r}")


def _private_graph(ctx):
    """A neptunedata client for this check's own one-instance cluster in the private subnets."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-npml-")
    writer = f"{name}-writer"
    subnets = f"{name}-subnets"
    labels = [{"Key": "sim2real", "Value": CHECK}]

    group = ec2.create_security_group(
        GroupName=f"{name}-sg", Description="sim2real graph cluster access", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove_cluster(neptune, ec2, name, writer, subnets, group))
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real graph cluster subnets",
        SubnetIds=net.private_subnet_ids, Tags=labels,
    )
    neptune.create_db_cluster(
        DBClusterIdentifier=name, Engine="neptune", DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[group], EnableIAMDatabaseAuthentication=True,
        StorageEncrypted=True, DeletionProtection=False, Tags=labels,
    )
    neptune.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=name, Engine="neptune",
        DBInstanceClass="db.t4g.medium", PubliclyAccessible=False, Tags=labels,
    )

    # A fresh instance takes many minutes to reach available.
    deadline = time.monotonic() + _INSTANCE_WAIT_S
    pause = 2.0
    while True:
        state = neptune.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
            "DBInstanceStatus"
        ]
        if state == "available":
            break
        assert state not in ("failed", "incompatible-network", "incompatible-parameters"), (
            f"cluster instance reached {state!r}"
        )
        assert time.monotonic() < deadline, f"cluster instance stuck in {state!r}"
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    return ctx.client(
        "neptunedata", endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}")
    )


def _remove_cluster(neptune, ec2, name, writer, subnets, group):
    """Delete instance, cluster, subnet group and security group in turn, each awaited until gone."""

    def await_gone(delete, read, missing):
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == missing:
                return
            raise
        pause = 2.0
        for _ in range(80):
            try:
                read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] == missing:
                    return
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 20.0)
        raise AssertionError(f"{name}: a deleted part is still present after its wait")

    await_gone(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=writer, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=writer),
        "DBInstanceNotFound",
    )
    await_gone(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=name),
        "DBClusterNotFoundFault",
    )
    try:
        neptune.delete_db_subnet_group(DBSubnetGroupName=subnets)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise
    for attempt in range(8):
        try:
            ec2.delete_security_group(GroupId=group)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(10 * (attempt + 1))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
