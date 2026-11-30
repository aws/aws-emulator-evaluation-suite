"""loader-job-unknown-loadid-rejected-by-get-and-cancel."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "loader-job-unknown-loadid-rejected-by-get-and-cancel"
GROUP = "query-error-semantics"
SERVICES = ["neptunedata"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """GetLoaderJobStatus and CancelLoaderJob reject a well-formed but never-issued loadId with
    InvalidParameterException and the exact "does not exist" messages naming that id, while both
    answer "200 OK" for a loadId StartLoaderJob on this cluster issued, which ListLoaderJobs lists."""
    # One teardown deadline for this run, shared by the loader-job, role and cluster teardowns.
    teardown = {}
    cluster = _own_neptune_cluster(ctx, "db.t4g.medium", teardown)
    cluster_id = cluster["DBClusterIdentifier"]
    endpoint = cluster["Endpoint"]
    client = ctx.client("neptunedata", endpoint_url=ctx.endpoint_url(f"{endpoint}:{cluster['Port']}"))
    iam = ctx.client("iam")
    neptune = ctx.client("neptune")
    s3 = ctx.client("s3")
    region = ctx.region

    # Positive control: a genuinely accepted loader job, so GetLoaderJobStatus and
    # CancelLoaderJob can be shown to accept a real loadId before the negative proves
    # they reject an unknown one. The bucket is in the cluster's Region, which the network's
    # S3 gateway endpoint serves.
    bucket_name = ctx.unique_name("sim2real-loader-")
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket_name)
    else:
        s3.create_bucket(
            Bucket=bucket_name, CreateBucketConfiguration={"LocationConstraint": region}
        )
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket_name))
    s3.put_bucket_tagging(
        Bucket=bucket_name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]}
    )
    s3.put_object(Bucket=bucket_name, Key="data/vertices.csv", Body=b"~id,~label\n")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket_name, Key="data/vertices.csv"))

    role_name = ctx.unique_name("sim2real-loader-role-")
    trust_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "rds.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    })
    valid_role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust_policy,
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    policy_name = "sim2real-loader-s3-read"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
            }],
        }),
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))

    # Neptune only lets StartLoaderJob assume a role on the cluster's AssociatedRoles list.
    _add_role_to_cluster_retrying_iam_propagation(neptune, cluster_id, valid_role_arn)
    ctx.on_cleanup(lambda: _remove_role_and_wait(neptune, cluster_id, valid_role_arn, teardown))
    _await_role_association_active(neptune, cluster_id, valid_role_arn)

    before_ids = set(client.list_loader_jobs()["payload"]["loadIds"])

    accepted = _start_loader_job_retrying_iam_propagation(
        client,
        source=f"s3://{bucket_name}/data/",
        s3BucketRegion=region,
        iamRoleArn=valid_role_arn,
    )
    accepted_load_id = accepted["payload"]["loadId"]

    cancelled = []

    def _cleanup_cancel_accepted():
        # Cancel the job unless run() already did or it finished, then wait until it leaves the
        # active statuses, so it stops reading the bucket before that is deleted.
        deadline = _teardown_deadline(teardown)
        status = client.get_loader_job_status(loadId=accepted_load_id)["payload"]["overallStatus"]["status"]
        if not cancelled and status in _LOAD_ACTIVE:
            client.cancel_loader_job(loadId=accepted_load_id)
        while status in _LOAD_ACTIVE:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"loader job {accepted_load_id} still {status} at the teardown deadline")
            time.sleep(2)
            status = client.get_loader_job_status(loadId=accepted_load_id)["payload"]["overallStatus"]["status"]

    ctx.on_cleanup(_cleanup_cancel_accepted)

    after_start_ids = set(client.list_loader_jobs()["payload"]["loadIds"])
    assert after_start_ids == before_ids | {accepted_load_id}, (
        before_ids,
        accepted_load_id,
        after_start_ids,
    )

    # Positive control for GetLoaderJobStatus: the genuinely-issued loadId is accepted.
    status_response = client.get_loader_job_status(loadId=accepted_load_id)
    assert status_response["status"] == "200 OK", status_response

    unknown_load_id = str(uuid.uuid4())

    get_code, get_message = _error(
        lambda: client.get_loader_job_status(loadId=unknown_load_id)
    )
    assert get_code == "InvalidParameterException", get_code
    expected_get = f"The load with id = {unknown_load_id} does not exist"
    assert get_message == expected_get, f"expected message {expected_get!r}, got {get_message!r}"

    cancel_code, cancel_message = _error(
        lambda: client.cancel_loader_job(loadId=unknown_load_id)
    )
    assert cancel_code == "InvalidParameterException", cancel_code
    expected_cancel = f"The load with id = {unknown_load_id} does not exist or not active"
    assert cancel_message == expected_cancel, (
        f"expected message {expected_cancel!r}, got {cancel_message!r}"
    )

    # Positive control for CancelLoaderJob: the genuinely-issued loadId is accepted --
    # this also cancels the loader job, standing in for the safety-net cleanup above.
    cancel_response = client.cancel_loader_job(loadId=accepted_load_id)
    assert cancel_response["status"] == "200 OK", cancel_response
    cancelled.append(accepted_load_id)

    after_ids = set(client.list_loader_jobs()["payload"]["loadIds"])
    assert accepted_load_id in after_ids, after_ids
    assert unknown_load_id not in after_ids, after_ids


# ===== helpers =====
def _error(fn):
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"expected the call to reject the unknown loadId, but it SUCCEEDED and returned {result!r}"
    )


def _add_role_to_cluster_retrying_iam_propagation(neptune, cluster_id, role_arn):
    """AddRoleToDBCluster inspects the role's just-written inline policy to classify its
    integration; that policy can transiently read as absent while IAM propagates. Bounded
    retry on exactly that failure mode, never on a genuine rejection.
    """
    deadline = time.monotonic() + 60
    while True:
        try:
            neptune.add_role_to_db_cluster(DBClusterIdentifier=cluster_id, RoleArn=role_arn)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            transient = (
                err["Code"] == "InvalidParameterValue"
                and "does not include the required permissions" in err.get("Message", "")
            )
            if not transient or time.monotonic() >= deadline:
                raise
            time.sleep(3)


def _await_role_association_active(neptune, cluster_id, role_arn):
    """AddRoleToDBCluster is asynchronous: the role sits at status PENDING before the
    cluster will accept it from StartLoaderJob. Bounded poll, no fixed sleep.
    """
    deadline = time.monotonic() + 120
    status = None
    while time.monotonic() < deadline:
        cluster = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        matches = [r for r in cluster["AssociatedRoles"] if r["RoleArn"] == role_arn]
        status = matches[0]["Status"] if matches else "MISSING"
        if status == "ACTIVE":
            return
        if status == "INVALID":
            raise AssertionError(f"role {role_arn} association went INVALID on {cluster_id}")
        time.sleep(3)
    raise AssertionError(f"role {role_arn} never reached ACTIVE on {cluster_id} (last: {status})")


def _start_loader_job_retrying_iam_propagation(client, *, source, s3BucketRegion, iamRoleArn):
    """StartLoaderJob resolves iamRoleArn against the cluster's associated-roles cache, which
    lags behind AddRoleToDBCluster reporting the association ACTIVE. Bounded retry on exactly
    that failure mode, never on a genuine rejection.
    """
    deadline = time.monotonic() + 240
    while True:
        try:
            return client.start_loader_job(
                source=source, format="csv", s3BucketRegion=s3BucketRegion, iamRoleArn=iamRoleArn,
            )
        except ClientError as exc:
            err = exc.response["Error"]
            transient = (
                err["Code"] == "InvalidParameterException"
                and "couldn't find the aws credential" in err.get("Message", "").lower()
            )
            if not transient or time.monotonic() >= deadline:
                raise
            time.sleep(3)


_LOAD_ACTIVE = ("LOAD_NOT_STARTED", "LOAD_IN_QUEUE", "LOAD_IN_PROGRESS")


def _remove_role_and_wait(neptune, cluster_id, role_arn, teardown) -> None:
    """Remove the role from the cluster and wait, every 2 s on the run's teardown deadline, until
    the cluster stops listing it; a cluster or association already gone is done."""
    deadline = _teardown_deadline(teardown)
    try:
        neptune.remove_role_from_db_cluster(DBClusterIdentifier=cluster_id, RoleArn=role_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("DBClusterNotFoundFault", "DBClusterRoleNotFound"):
            return
        raise
    while True:
        cluster = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        if all(r["RoleArn"] != role_arn for r in cluster.get("AssociatedRoles") or []):
            return
        if time.monotonic() >= deadline:
            raise TimeoutError(f"role {role_arn} still associated with {cluster_id} at the teardown deadline")
        time.sleep(2)


def _teardown_deadline(teardown) -> float:
    """The run's one teardown deadline: 1740 s from the first teardown, inside the suite's 1800 s
    cleanup budget."""
    if "deadline" not in teardown:
        teardown["deadline"] = time.monotonic() + 1740
    return teardown["deadline"]


def _own_neptune_cluster(ctx, instance_class: str, teardown) -> dict:
    """Create this check's own Neptune cluster and one instance in the run's shared network,
    register their teardown, and return the cluster once its instance is available.

    neptunedata has no regional endpoint: every operation targets one cluster, reached from inside
    the network's VPC. The instance sits in the private subnets and is not publicly accessible, the
    security group admits port 8182 only from ctx.private_ingress, and the cluster requires IAM
    database authentication, so every request carries a SigV4 signature.
    """
    import time as _time
    from botocore.exceptions import ClientError as _ClientError

    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    network = ctx.network()
    cluster_id = ctx.unique_name("sim2real-behav-neptunedata-")
    instance_id = f"{cluster_id}-i1"
    subnet_group_name = f"{cluster_id}-subnets"
    tags = [
        {"Key": "sim2real:managed", "Value": "true"},
        {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    ]

    sg_id = ec2.create_security_group(
        GroupName=f"{cluster_id}-sg",
        Description="sim2real neptunedata check",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_neptune_cluster(neptune, ec2, instance_id, cluster_id, subnet_group_name, sg_id, teardown)
    )
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(8182)])
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnet_group_name,
        DBSubnetGroupDescription="sim2real neptunedata check",
        SubnetIds=network.private_subnet_ids,
        Tags=tags,
    )
    neptune.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="neptune",
        DeletionProtection=False,
        StorageEncrypted=True,
        DBSubnetGroupName=subnet_group_name,
        VpcSecurityGroupIds=[sg_id],
        EnableIAMDatabaseAuthentication=True,
        Tags=tags,
    )
    neptune.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBInstanceClass=instance_class,
        Engine="neptune",
        DBClusterIdentifier=cluster_id,
        PubliclyAccessible=False,
        Tags=tags,
    )

    # A new Neptune instance takes minutes to become available; wait up to 25 minutes.
    instance_wait_s = 1500
    deadline = _time.monotonic() + instance_wait_s
    status = None
    while _time.monotonic() < deadline:
        try:
            status = neptune.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]["DBInstanceStatus"]
        except _ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
        if status == "available":
            break
        if status in ("failed", "incompatible-parameters", "incompatible-network"):
            raise AssertionError(f"Neptune instance entered a bad state: {status}")
        _time.sleep(2)
    else:
        raise AssertionError(f"Neptune instance never became available (last status: {status})")

    return neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _delete_neptune_cluster(neptune, ec2, instance_id, cluster_id, subnet_group_name, sg_id, teardown):
    """Delete the instance, the cluster (no final snapshot), its subnet group and its security
    group, in that order, waiting for each delete. Every step runs even if an earlier one
    fails; then the teardown raises naming each step that failed. All steps run on the run's one
    1740 s teardown deadline, inside the suite's 1800 s cleanup budget.
    """
    import time as _time
    from botocore.exceptions import ClientError as _ClientError

    teardown_deadline = _teardown_deadline(teardown)

    def _gone(delete, describe, gone_code, busy_codes):
        deleted = False
        while True:
            try:
                if not deleted:
                    delete()
                    deleted = True
                describe()
            except _ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == gone_code:
                    return
                if code not in busy_codes:
                    raise
            if _time.monotonic() >= teardown_deadline:
                raise TimeoutError("still present at the 1740 s teardown deadline")
            _time.sleep(2)

    # Wire codes as the neptune model's awsQueryError traits give them; the suffix is not
    # uniform: DBInstanceNotFound and InvalidDBInstanceState drop "Fault", while
    # DBClusterNotFoundFault, InvalidDBClusterStateFault, DBSubnetGroupNotFoundFault and
    # InvalidDBSubnetGroupStateFault keep it (DescribeDBSubnetGroups on a missing name answers
    # DBSubnetGroupNotFoundFault on real AWS).
    steps = [
        (f"instance {instance_id}", lambda: _gone(
            lambda: neptune.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_instances(DBInstanceIdentifier=instance_id),
            "DBInstanceNotFound", {"InvalidDBInstanceState"},
        )),
        (f"cluster {cluster_id}", lambda: _gone(
            lambda: neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
            lambda: neptune.describe_db_clusters(DBClusterIdentifier=cluster_id),
            "DBClusterNotFoundFault", {"InvalidDBClusterStateFault"},
        )),
        (f"subnet group {subnet_group_name}", lambda: _gone(
            lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=subnet_group_name),
            lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=subnet_group_name),
            "DBSubnetGroupNotFoundFault", {"InvalidDBSubnetGroupStateFault"},
        )),
        (f"security group {sg_id}", lambda: _gone(
            lambda: ec2.delete_security_group(GroupId=sg_id),
            lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
            "InvalidGroup.NotFound", {"DependencyViolation"},
        )),
    ]
    failures = []
    for what, step in steps:
        try:
            step()
        except Exception as exc:  # noqa: BLE001 - every step runs; each failure is raised below
            failures.append(f"{what}: {exc!r}")
    if failures:
        raise RuntimeError(f"Neptune teardown failed: {'; '.join(failures)}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
