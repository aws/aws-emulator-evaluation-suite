"""list-ml-model-training-jobs-max-items-and-role-arn-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-ml-model-training-jobs-max-items-and-role-arn-rejected"
GROUP = "ml-validation"
SERVICES = ["neptunedata"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "net:private", "plane:data")
def run(ctx) -> None:
    """ListMLModelTrainingJobs answers maxItems=1024 and a well-formed role ARN with an empty list,
    and refuses maxItems=1025 and a malformed role ARN with InvalidParameterException.
    """
    nd = _private_graph(ctx, "db.t4g.medium")

    at_limit = nd.list_ml_model_training_jobs(maxItems=1024)["ids"]
    assert at_limit == [], f"expected no training jobs on a new cluster at maxItems=1024, got {at_limit!r}"

    code, message = _refusal(lambda: nd.list_ml_model_training_jobs(maxItems=1025))
    assert code == "InvalidParameterException", f"maxItems=1025: expected InvalidParameterException, got {code!r}"
    expected = "Max allowed value of maxItems is 1024"
    assert message == expected, f"maxItems=1025: expected {expected!r}, got {message!r}"

    role_arn = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-nml-')}"
    well_formed = nd.list_ml_model_training_jobs(neptuneIamRoleArn=role_arn)["ids"]
    assert well_formed == [], f"expected an empty list for a well-formed role ARN, got {well_formed!r}"

    code, message = _refusal(lambda: nd.list_ml_model_training_jobs(neptuneIamRoleArn="role-without-arn-form"))
    assert code == "InvalidParameterException", (
        f"malformed neptuneIamRoleArn: expected InvalidParameterException, got {code!r}"
    )
    expected = "Invalid IAM Role ARN provided."
    assert message == expected, f"malformed neptuneIamRoleArn: expected {expected!r}, got {message!r}"


def _refusal(call):
    """(code, message) of the ClientError call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the request succeeded with {answer!r}")


def _private_graph(ctx, instance_class):
    """A one-writer cluster in private subnets with IAM auth; returns its signed neptunedata client.

    Retries are off so a server-side answer is seen once, never re-sent.
    """
    neptune = ctx.client("neptune")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    base = ctx.unique_name("sim2real-behav-npd-")
    marker = [{"Key": "sim2real", "Value": CHECK}]
    sg = ec2.create_security_group(
        GroupName=f"{base}-sg", Description="sim2real graph cluster", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": marker}],
    )["GroupId"]
    ctx.on_cleanup(lambda sg_id=sg: _drop_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(8182)])
    subnets = f"{base}-sn"
    neptune.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real graph cluster",
        SubnetIds=net.private_subnet_ids, Tags=marker,
    )
    ctx.on_cleanup(lambda n=subnets: _drop_subnet_group(neptune, n))
    neptune.create_db_cluster(
        DBClusterIdentifier=base, Engine="neptune", DeletionProtection=False,
        StorageEncrypted=True, DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg],
        EnableIAMDatabaseAuthentication=True, Tags=marker,
    )
    ctx.on_cleanup(lambda c=base: _drop_cluster(neptune, c))
    writer = f"{base}-w"
    neptune.create_db_instance(
        DBInstanceIdentifier=writer, DBInstanceClass=instance_class, Engine="neptune",
        DBClusterIdentifier=base, PubliclyAccessible=False, Tags=marker,
    )
    ctx.on_cleanup(lambda i=writer: _drop_instance(neptune, i))
    budget_s = min(1500.0, _wait_budget(ctx, 300))
    deadline = time.monotonic() + budget_s
    while neptune.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0][
        "DBInstanceStatus"
    ] != "available":
        if time.monotonic() > deadline:
            raise AssertionError(f"writer instance not available within {budget_s:.0f}s")
        time.sleep(2)
    cluster = neptune.describe_db_clusters(DBClusterIdentifier=base)["DBClusters"][0]
    return ctx.client(
        "neptunedata",
        endpoint_url=ctx.endpoint_url(f"{cluster['Endpoint']}:{cluster['Port']}"),
        config=Config(retries={"total_max_attempts": 1}, read_timeout=120),
    )


def _gone_after(delete, describe, gone_code, busy_code, budget_s=900):
    """Send delete (again only while the holder is busy), then poll describe until gone_code."""
    deadline = time.monotonic() + budget_s
    sent = False
    while True:
        try:
            if not sent:
                delete()
                sent = True
            describe()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code:
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still present after {budget_s}s")
        time.sleep(2)


def _drop_instance(neptune, ident):
    _gone_after(
        lambda: neptune.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_instances(DBInstanceIdentifier=ident),
        "DBInstanceNotFound", "InvalidDBInstanceState",
    )


def _drop_cluster(neptune, ident):
    _gone_after(
        lambda: neptune.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True),
        lambda: neptune.describe_db_clusters(DBClusterIdentifier=ident),
        "DBClusterNotFoundFault", "InvalidDBClusterStateFault",
    )


def _drop_subnet_group(neptune, name):
    _gone_after(
        lambda: neptune.delete_db_subnet_group(DBSubnetGroupName=name),
        lambda: neptune.describe_db_subnet_groups(DBSubnetGroupName=name),
        "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault",
    )


def _drop_sg(ec2, sg_id):
    _gone_after(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        lambda: ec2.describe_security_groups(GroupIds=[sg_id]),
        "InvalidGroup.NotFound", "DependencyViolation",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
