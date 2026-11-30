"""ml-model-transform-cancel-unknown-id-not-found."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-model-transform-cancel-unknown-id-not-found"
GROUP = "ml-job-lookup"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """Cancelling a model transform job id the cluster never started answers HTTP 404
    MLResourceNotFoundException with the invalid-ID message, while listing the cluster's active
    transform jobs succeeds and does not name that id.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/machine-learning-api-exceptions.html
    """
    graph = _graph_client(ctx)
    engine = graph.get_engine_status()
    assert engine.get("status") == "healthy", f"engine status was {engine.get('status')!r}"

    job_id = ctx.unique_name("sim2real-xform-")
    active = graph.list_ml_model_transform_jobs()
    assert isinstance(active.get("ids"), list), f"transform job listing carried no id list: {active!r}"
    assert job_id not in active["ids"], "the transform job listing already named the unstarted id"

    status, code, message = _refusal(lambda: graph.cancel_ml_model_transform_job(id=job_id))
    assert code == "MLResourceNotFoundException", f"cancel of an unknown job answered code {code!r}"
    assert message == "Invalid ID provided. Please check whether a resource with the given ID exists.", (
        f"message was {message!r}"
    )
    assert status == 404, f"cancel of an unknown job answered HTTP {status!r}"


def _refusal(call):
    """(HTTP status, code, message) of the ClientError call() raises; success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"].get("HTTPStatusCode"), err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _graph_client(ctx):
    """A neptunedata client for a new private, IAM-authenticated cluster of one instance."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-mlx-")
    marks = [{"Key": "sim2real", "Value": "neptunedata"}]
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real ML transform cancel", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_security_group(GroupId=group_id),
                                   "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real",
                                   SubnetIds=net.private_subnet_ids, Tags=marks)
    ctx.on_cleanup(lambda: _remove(lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=name),
                                   "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))
    neptune.create_db_cluster(DBClusterIdentifier=name, Engine="neptune", DeletionProtection=False,
                              DBSubnetGroupName=name, VpcSecurityGroupIds=[group_id],
                              EnableIAMDatabaseAuthentication=True, StorageEncrypted=True, Tags=marks)
    ctx.on_cleanup(lambda: _remove(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=name, SkipFinalSnapshot=True),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault",
        present=lambda: neptune.describe_db_clusters(DBClusterIdentifier=name)))
    member = f"{name}-w"
    neptune.create_db_instance(DBInstanceIdentifier=member, DBInstanceClass="db.t4g.medium",
                               Engine="neptune", DBClusterIdentifier=name,
                               PubliclyAccessible=False, Tags=marks)
    ctx.on_cleanup(lambda: _remove(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=member, SkipFinalSnapshot=True),
        "DBInstanceNotFound", "InvalidDBInstanceState",
        present=lambda: neptune.describe_db_instances(DBInstanceIdentifier=member)))
    # Instance provisioning takes several minutes; bound the wait by the check's remaining time.
    limit = time.monotonic() + min(1500, ctx.time_left() - 400)
    state = None
    while time.monotonic() < limit:
        state = neptune.describe_db_instances(DBInstanceIdentifier=member)["DBInstances"][0]["DBInstanceStatus"]
        if state == "available":
            break
        time.sleep(2)
    assert state == "available", f"the cluster instance last reported status {state!r}"
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=name)["DBClusters"][0]
    return ctx.client("neptunedata",
                      endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}"))


def _remove(delete, gone, busy, present=None):
    """Send delete (again while the resource is busy), then poll present() until the gone code."""
    limit = time.monotonic() + 1200
    sent = False
    while True:
        try:
            if not sent:
                delete()
                sent = True
            if present is None:
                return
            present()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy:
                raise
        if time.monotonic() > limit:
            raise TimeoutError("the resource was still present 1200 s after its delete")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
