"""data-plane-parameter-refusals-name-the-rejected-value."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-plane-parameter-refusals-name-the-rejected-value"
GROUP = "query-error-semantics"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A cluster's endpoint refuses a malformed loadId, an unknown Gremlin profile serializer, maxItems
    above 1024 and a non-ARN role with InvalidParameterException naming the value, while each legal
    neighbour passes that validation; ListLoaderJobs accepts a limit of 101 and answers an empty list.

    Reference: https://docs.aws.amazon.com/neptune/latest/data-api/API_ListMLEndpoints.html
    """
    host, port = _fresh_cluster(ctx)
    graph = ctx.client(
        "neptunedata",
        endpoint_url=ctx.endpoint_url(f"{host}:{port}"),
        config=Config(retries={"total_max_attempts": 1}, read_timeout=60),
    )

    # Loader: a fresh cluster has no load jobs, at the documented maximum limit and one above it.
    for limit in (100, 101):
        listed = graph.list_loader_jobs(limit=limit)
        assert (listed["status"], listed["payload"]["loadIds"]) == ("200 OK", []), (
            f"ListLoaderJobs(limit={limit}) on a cluster with no loads answered {listed!r}"
        )

    bad_load_id = "not-a-load-id"
    code, msg = _refusal(lambda: graph.get_loader_job_status(loadId=bad_load_id))
    assert code == "InvalidParameterException" and msg.startswith("Invalid loadId") and msg.endswith(
        bad_load_id
    ), f"a loadId that is not a UUID: {(code, msg)!r}"
    unknown_load_id = str(uuid.uuid4())
    code, msg = _refusal(lambda: graph.get_loader_job_status(loadId=unknown_load_id))
    assert (
        code == "InvalidParameterException"
        and msg.startswith("The load with id")
        and msg.endswith("does not exist")
        and unknown_load_id in msg
    ), f"a well-formed loadId this cluster never issued passes the format check: {(code, msg)!r}"
    # Gremlin profile: the default serializer profiles the query; an unknown one is refused.
    query = "g.V().limit(1)"
    report = graph.execute_gremlin_profile_query(gremlinQuery=query)["output"].read().decode()
    assert "Neptune Gremlin Profile" in report and f"Query String\n============\n{query}\n" in report, (
        f"profile report does not name the profiled query: {report[:300]!r}"
    )
    serializer = "application/x-sim2real-unknown"
    code, msg = _refusal(lambda: graph.execute_gremlin_profile_query(gremlinQuery=query, serializer=serializer))
    assert code == "InvalidParameterException" and msg.startswith("Unsupported serializer") and msg.endswith(
        serializer
    ), f"an unknown profile serializer: {(code, msg)!r}"
    # ML endpoints: maxItems 1024 passes validation and reaches the missing-role check that a cluster
    # with no associated role answers; 1025 is refused first. A non-ARN role is refused by its shape.
    for label, call in (
        ("maxItems at its 1024 limit", lambda: graph.list_ml_endpoints(maxItems=1024)),
        (
            "a well-formed role ARN the cluster does not hold",
            lambda: graph.list_ml_endpoints(
                neptuneIamRoleArn=f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-unassociated-')}"
            ),
        ),
    ):
        code, msg = _refusal(call)
        assert (
            code == "MissingParameterException"
            and msg.startswith("Unable to load credentials")
            and msg.endswith("to this request.")
            and "IAM role" in msg
        ), f"{label}: {(code, msg)!r}"
    code, msg = _refusal(lambda: graph.list_ml_endpoints(maxItems=1025))
    assert code == "InvalidParameterException" and msg.startswith("Max allowed value of maxItems") and msg.endswith(
        "1024"
    ), f"maxItems one above its limit: {(code, msg)!r}"
    code, msg = _refusal(lambda: graph.list_ml_endpoints(neptuneIamRoleArn="not-an-arn"))
    assert code == "InvalidParameterException" and msg.startswith("Invalid IAM Role ARN") and msg.endswith(
        "provided."
    ), f"a role value that is not an ARN: {(code, msg)!r}"

def _refusal(call):
    """(code, message) of the refusal ``call`` gets; a success raises, naming what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _fresh_cluster(ctx):
    """A one-instance cluster of this check's own in the private subnets, IAM-authenticated, port 8182
    open only to the private ingress; returns its endpoint host and port once the instance is up."""
    rds = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    ident = ctx.unique_name("sim2real-behav-ndparam-")
    member = f"{ident}-m1"
    subnets = f"{ident}-net"
    marks = [{"Key": "sim2real:managed", "Value": "true"}, {"Key": "sim2real-check", "Value": CHECK}]

    group = ec2.create_security_group(
        GroupName=f"{ident}-sg", Description="sim2real graph parameter check", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marks}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _until_gone(
        lambda: ec2.delete_security_group(GroupId=group), None, "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=group, IpPermissions=[ctx.private_ingress(8182)])

    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real graph parameter check",
        SubnetIds=net.private_subnet_ids, Tags=marks,
    )
    ctx.on_cleanup(lambda: _until_gone(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets), None,
        "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))

    rds.create_db_cluster(
        DBClusterIdentifier=ident, Engine="neptune", DeletionProtection=False, StorageEncrypted=True,
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[group], EnableIAMDatabaseAuthentication=True,
        Tags=marks,
    )
    ctx.on_cleanup(lambda: _until_gone(
        lambda: rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        lambda: rds.describe_db_clusters(DBClusterIdentifier=ident),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault"))

    rds.create_db_instance(
        DBInstanceIdentifier=member, DBInstanceClass="db.t4g.medium", Engine="neptune",
        DBClusterIdentifier=ident, PubliclyAccessible=False, Tags=marks,
    )
    ctx.on_cleanup(lambda: _until_gone(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=member, SkipFinalSnapshot=True),
        lambda: rds.describe_db_instances(DBInstanceIdentifier=member),
        "DBInstanceNotFound", "InvalidDBInstanceState"))

    # Provisioning one instance takes minutes; polled with a growing interval, bounded at 25.
    deadline = time.monotonic() + 1500
    state = None
    polls = 0
    while state != "available":
        state = rds.describe_db_instances(DBInstanceIdentifier=member)["DBInstances"][0]["DBInstanceStatus"]
        if state in ("failed", "incompatible-network", "incompatible-parameters"):
            raise AssertionError(f"instance reached {state!r} instead of 'available'")
        if state != "available":
            if time.monotonic() > deadline:
                raise AssertionError(f"instance still {state!r} after 1500 s")
            time.sleep(_interval(polls))
            polls += 1
    found = rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    return found["Endpoint"], found["Port"]


def _interval(polls):
    """Seconds to wait before the next poll: 5 s, doubling to a 30 s ceiling."""
    return min(5 * 2 ** polls, 30)


def _until_gone(delete, read, gone_code, busy_code):
    """Send ``delete`` until accepted (at most 10 sends while ``busy_code`` answers), then read until
    ``gone_code``, backing off between calls. Any other error raises, and so does the 1500 s bound."""
    deadline = time.monotonic() + 1500
    accepted = False
    sends = 0
    polls = 0
    while True:
        try:
            if not accepted:
                sends += 1
                delete()
                accepted = True
            if read is None:
                return
            read()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code or sends >= 10:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still present 1500 s after its delete (last wait: {busy_code})")
        time.sleep(_interval(polls))
        polls += 1


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
