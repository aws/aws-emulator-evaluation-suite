"""job-and-query-list-requests-with-bad-ids-or-flags-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-and-query-list-requests-with-bad-ids-or-flags-rejected"
GROUP = "query-error-semantics"
SERVICES = ["neptunedata"]

_ML_NOT_FOUND = "Invalid ID provided. Please check whether a resource with the given ID exists."


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """A loadId that is not a UUID, an unknown ML training, processing or transform job id, and a
    non-boolean includeWaiting are each refused with their own code and message, while the list
    reads beside them succeed and never show the refused id.

    Reference: https://docs.aws.amazon.com/neptune/latest/userguide/load-api-reference-cancel.html
    Reference: https://docs.aws.amazon.com/neptune/latest/data-api/API_CancelMLModelTrainingJob.html
    """
    endpoint = _cluster_endpoint(ctx)
    graph = ctx.client(
        "neptunedata", endpoint_url=endpoint, config=Config(retries={"total_max_attempts": 1})
    )
    # A client that leaves request members unchecked, so a value the SDK would refuse locally
    # reaches the cluster as a raw query string.
    raw_graph = ctx.client(
        "neptunedata",
        endpoint_url=endpoint,
        config=Config(retries={"total_max_attempts": 1}, parameter_validation=False),
    )

    # Loader: the id format is validated before any lookup.
    malformed_load = f"load-{uuid.uuid4().hex[:12]}"
    unknown_load = str(uuid.uuid4())
    listed = graph.list_loader_jobs()
    assert listed["status"] == "200 OK", f"ListLoaderJobs status {listed['status']!r}"
    load_ids = listed["payload"]["loadIds"]
    assert malformed_load not in load_ids and unknown_load not in load_ids, load_ids

    got = _refusal(lambda: graph.cancel_loader_job(loadId=malformed_load))
    want = (400, "InvalidParameterException", f"Invalid loadId. Supplied loadId: {malformed_load}")
    assert got == want, f"CancelLoaderJob on a non-UUID id: expected {want!r}, got {got!r}"
    got = _refusal(lambda: graph.get_loader_job_status(loadId=malformed_load))
    assert got == want, f"GetLoaderJobStatus on a non-UUID id: expected {want!r}, got {got!r}"
    # The well-formed neighbour passes the format check and fails only the lookup.
    got = _refusal(lambda: graph.cancel_loader_job(loadId=unknown_load))
    want = (
        400,
        "InvalidParameterException",
        f"The load with id = {unknown_load} does not exist or not active",
    )
    assert got == want, f"CancelLoaderJob on an unknown UUID: expected {want!r}, got {got!r}"
    after = graph.list_loader_jobs()["payload"]["loadIds"]
    assert malformed_load not in after and unknown_load not in after, after

    # Neptune ML: an id no job carries is not found, for each job family's cancel.
    ml_id = f"sim2real-{uuid.uuid4().hex[:16]}"
    training_ids = graph.list_ml_model_training_jobs()["ids"]
    processing_ids = graph.list_ml_data_processing_jobs()["ids"]
    assert ml_id not in training_ids and ml_id not in processing_ids, (training_ids, processing_ids)
    want = (404, "MLResourceNotFoundException", _ML_NOT_FOUND)
    for what, call in (
        ("CancelMLModelTrainingJob", lambda: graph.cancel_ml_model_training_job(id=ml_id)),
        (
            "CancelMLDataProcessingJob",
            lambda: graph.cancel_ml_data_processing_job(id=ml_id, clean=True),
        ),
        ("CancelMLModelTransformJob", lambda: graph.cancel_ml_model_transform_job(id=ml_id)),
        ("GetMLModelTrainingJob", lambda: graph.get_ml_model_training_job(id=ml_id)),
    ):
        got = _refusal(call)
        assert got == want, f"{what} on an unknown id: expected {want!r}, got {got!r}"
    assert ml_id not in graph.list_ml_model_training_jobs()["ids"], "refused id became listed"
    assert ml_id not in graph.list_ml_data_processing_jobs()["ids"], "refused id became listed"

    # Gremlin query list: includeWaiting accepts true and false only.
    for flag in (True, False):
        status = graph.list_gremlin_queries(includeWaiting=flag)
        assert status["runningQueryCount"] == 0 and status["queries"] == [], (flag, status)
    got = _refusal(lambda: raw_graph.list_gremlin_queries(includeWaiting="sometimes"))
    want = (400, "InvalidParameterException", "Boolean value required for: includeWaiting")
    assert got == want, f"ListGremlinQueries with a non-boolean flag: expected {want!r}, got {got!r}"


# ===== helpers =====
def _refusal(call):
    """(HTTP status, code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"].get("HTTPStatusCode"),
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
        )
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the request was accepted: {answer!r}")


def _cluster_endpoint(ctx) -> str:
    """Provision a one-instance Neptune cluster with IAM auth in the private subnets, register
    its teardown, and return its writer address once the instance is available."""
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    base = ctx.unique_name("sim2real-ndrej-")
    label = [{"Key": "sim2real", "Value": CHECK}]
    deadline = {}

    group_id = ec2.create_security_group(
        GroupName=f"{base}-sg",
        Description="sim2real graph endpoint access",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_until_gone(
            lambda: ec2.delete_security_group(GroupId=group_id),
            lambda: ec2.describe_security_groups(GroupIds=[group_id]),
            "InvalidGroup.NotFound", {"DependencyViolation"}, deadline,
        )
    )
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(8182)])

    subnets = f"{base}-net"
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real graph subnets",
        SubnetIds=net.private_subnet_ids,
        Tags=label,
    )
    ctx.on_cleanup(
        lambda: _delete_until_gone(
            lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnets),
            lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=subnets),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"}, deadline,
        )
    )

    neptune.create_db_cluster(
        DBClusterIdentifier=base,
        Engine="neptune",
        DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[group_id],
        EnableIAMDatabaseAuthentication=True,
        StorageEncrypted=True,
        DeletionProtection=False,
        Tags=label,
    )
    ctx.on_cleanup(
        lambda: _delete_until_gone(
            lambda: neptune.delete_db_cluster(DBClusterIdentifier=base, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_clusters(DBClusterIdentifier=base),
            "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"}, deadline,
        )
    )

    writer = f"{base}-w"
    neptune.create_db_instance(
        DBInstanceIdentifier=writer,
        DBInstanceClass="db.t4g.medium",
        Engine="neptune",
        DBClusterIdentifier=base,
        PubliclyAccessible=False,
        Tags=label,
    )
    ctx.on_cleanup(
        lambda: _delete_until_gone(
            lambda: neptune.delete_db_instance(DBInstanceIdentifier=writer, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_instances(DBInstanceIdentifier=writer),
            "DBInstanceNotFound", {"InvalidDBInstanceState"}, deadline,
        )
    )

    # Instance provisioning takes many minutes; poll its status for up to 25 minutes.
    give_up = time.monotonic() + 1500
    state = None
    pause = 2.0
    while True:
        state = neptune.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
            "DBInstanceStatus"
        ]
        if state == "available":
            break
        if state in ("failed", "incompatible-network", "incompatible-parameters"):
            raise AssertionError(f"graph instance stopped provisioning in state {state!r}")
        if time.monotonic() > give_up:
            raise AssertionError(f"graph instance not available after 1500 s (state {state!r})")
        # Back off from 2 s to 30 s: provisioning is slow and the reads stay few.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=base)["DBClusters"][0]
    return ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}")


def _delete_until_gone(delete, read, gone_code, busy_codes, deadline) -> None:
    """Send ``delete`` once it is accepted, then read until ``gone_code``; every teardown shares
    one 1740 s deadline, set by the first to run."""
    end = deadline.setdefault("at", time.monotonic() + 1740)
    sent = False
    pause = 2.0
    while True:
        try:
            if not sent:
                delete()
                sent = True
            read()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code not in busy_codes:
                raise
        if time.monotonic() > end:
            raise TimeoutError(f"still present at the teardown deadline (last read before {gone_code})")
        # Back off from 2 s to 30 s, so a slow delete is read and re-sent only a few times.
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
