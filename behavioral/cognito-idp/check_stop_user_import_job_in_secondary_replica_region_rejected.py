"""stop-user-import-job-in-secondary-replica-region-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-user-import-job-in-secondary-replica-region-rejected"
GROUP = "replication"
SERVICES = ["cognito-idp"]

# Provisioning and removing a replica each take minutes; the runner budget follows this bound.
_REPLICA_WAIT_S = 1500.0
_REGION_REFUSAL = "This operation is not enabled in this region for this User Pool"


def _bound(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    """A wait of at most ``cap_s`` that stays inside the time the runner has left."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it returned {answer!r}")


def _wait_for(read, ok, budget_s: float, what: str):
    """Read until ``ok`` holds on the value read; fail with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not observed within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _replica_entry(idp, pool_id: str, region: str):
    listed = idp.list_user_pool_replicas(UserPoolId=pool_id)["UserPoolReplicas"]
    return next((r for r in listed if r["RegionName"] == region), None)


def _remove_replica(ctx, idp, pool_id: str, region: str) -> None:
    """Take the replica out of service if active, delete it, and wait until it is no longer listed."""
    budget = _bound(ctx, _REPLICA_WAIT_S)
    entry = _wait_for(
        lambda: _replica_entry(idp, pool_id, region),
        lambda e: e is None or e["Status"] in ("ACTIVE", "INACTIVE"),
        budget, "the replica settling in a deletable state",
    )
    if entry is None:
        return
    if entry["Status"] == "ACTIVE":
        idp.update_user_pool_replica(UserPoolId=pool_id, RegionName=region, Status="INACTIVE")
        _wait_for(
            lambda: _replica_entry(idp, pool_id, region),
            lambda e: e is None or e["Status"] == "INACTIVE",
            budget, "the replica going INACTIVE",
        )
    pause = 2.0
    for attempt in range(8):
        try:
            idp.delete_user_pool_replica(UserPoolId=pool_id, RegionName=region)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A replica whose last change has not finished refuses deletion for a while.
            if code != "InvalidParameterException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    _wait_for(lambda: _replica_entry(idp, pool_id, region), lambda e: e is None, budget,
              "the replica leaving the primary's replica list")


def _pool_absent(idp, pool_id: str) -> bool:
    try:
        idp.describe_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ResourceNotFoundException":
            return True
        # A secondary Region that still holds the pool refuses to describe it.
        if code == "OperationNotEnabledException":
            return False
        raise
    return False


def _user_status(idp, pool_id: str, username: str):
    """The user's status as AdminGetUser reads it, or None while the user cannot be found."""
    try:
        return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("UserNotFoundException", "ResourceNotFoundException"):
            return None
        raise


def _remove_pool(ctx, idp, remote, pool_id: str, state: dict) -> None:
    """Delete the pool, then wait until neither Region describes it, before its key or role goes."""
    pause = 2.0
    for attempt in range(8):
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # Deletion is refused while a just-removed replica is still detaching.
            if code != "InvalidParameterException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    budget = _bound(ctx, _REPLICA_WAIT_S)
    _wait_for(lambda: _pool_absent(idp, pool_id), bool, budget, "the pool's deletion in the primary Region")
    _wait_for(lambda: _pool_absent(remote, pool_id), bool, budget, "the pool's deletion in the replica Region")
    state["pool_gone"] = True


def _schedule_key_deletion(kms, key_id: str, state: dict) -> None:
    """Retire the key only after the pool it encrypts is gone from both Regions."""
    if not state.get("pool_gone"):
        raise AssertionError("the directory key stays enabled: its user pool was not confirmed deleted")
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _replicated_key(ctx, partition: str, remote_region: str, state: dict) -> str:
    """A multi-Region key the pool can encrypt with, replicated to the replica Region."""
    kms = ctx.client("kms")
    remote_kms = ctx.client("kms", region=remote_region)
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OwnerAccount",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "CognitoDirectoryEncryption",
                "Effect": "Allow",
                "Principal": {"Service": ["cognito-idp.amazonaws.com", "identitystore.amazonaws.com"]},
                "Action": [
                    "kms:DescribeKey", "kms:CreateGrant", "kms:Encrypt", "kms:Decrypt",
                    "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:ReEncryptFrom", "kms:ReEncryptTo",
                ],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            },
        ],
    })
    meta = kms.create_key(
        MultiRegion=True,
        Policy=policy,
        Description="sim2real directory key for a replicated user pool",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id = meta["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k, state))
    key_shape = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/mrk-[0-9a-f]{{32}}"
    assert re.fullmatch(key_shape, meta["Arn"]), f"multi-Region key ARN {meta['Arn']!r} is not {key_shape}"

    kms.replicate_key(
        KeyId=key_id, ReplicaRegion=remote_region, Policy=policy,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(remote_kms, k, state))
    _wait_for(
        lambda: remote_kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled",
        _bound(ctx, 180.0), "the replica key becoming Enabled",
    )
    return meta["Arn"]


def _import_role(ctx, partition: str) -> str:
    """A role Amazon Cognito assumes to write import-job logs, with an inline logs policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-imp-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    role_shape = rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}"
    assert re.fullmatch(role_shape, arn), f"role ARN {arn!r} is not {role_shape}"
    logs = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:DescribeLogStreams",
                       "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/cognito/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="import-logs", PolicyDocument=json.dumps(logs))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="import-logs"), "NoSuchEntity"
    ))
    return arn


def _create_job(idp, pool_id: str, role_arn: str, job_name: str):
    """CreateUserImportJob, waiting out the new role's propagation with a bounded backoff."""
    pause = 2.0
    for attempt in range(10):
        try:
            return idp.create_user_import_job(
                UserPoolId=pool_id, JobName=job_name, CloudWatchLogsRoleArn=role_arn
            )["UserImportJob"]
        except ClientError as exc:
            # A role that IAM has not yet propagated reads as an invalid role parameter.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary replica refuses StopUserImportJob with OperationNotEnabledException for a job
    the primary created, the job stays Created, and the primary judges the same job by its state.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-multi-region.html
    """
    remote_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    idp = ctx.client("cognito-idp")
    remote = ctx.client("cognito-idp", region=remote_region)
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    state: dict = {}

    key_arn = _replicated_key(ctx, partition, remote_region, state)
    role_arn = _import_role(ctx, partition)

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-repl-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        KeyConfiguration={"KeyType": "CUSTOMER_MANAGED_KEY", "KmsKeyArn": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda p=pool_id: _remove_pool(ctx, idp, remote, p, state))
    pool_shape = rf"{re.escape(ctx.region)}_[0-9A-Za-z]+"
    assert re.fullmatch(pool_shape, pool_id), f"user pool id {pool_id!r} is not {pool_shape}"

    idp.create_user_pool_replica(UserPoolId=pool_id, RegionName=remote_region)
    ctx.on_cleanup(lambda p=pool_id: _remove_replica(ctx, idp, p, remote_region))
    replica = _wait_for(
        lambda: _replica_entry(idp, pool_id, remote_region),
        lambda e: e is not None and e["Status"] == "INACTIVE",
        _bound(ctx, _REPLICA_WAIT_S), "the new replica settling INACTIVE",
    )
    assert replica["Role"] == "SECONDARY", f"the new replica's role is {replica['Role']!r}, not SECONDARY"

    username = ctx.unique_name("member")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    # The replica answers directory reads once the primary's users have synchronised to it.
    synced = _wait_for(lambda: _user_status(remote, pool_id, username), lambda s: s is not None,
                       _bound(ctx, 600.0), "the user replicating to the secondary Region")
    assert synced == "FORCE_CHANGE_PASSWORD", f"the replica reads the user's status as {synced!r}"

    job_name = ctx.unique_name("imp").replace("-", "")[:20]
    job = _create_job(idp, pool_id, role_arn, job_name)
    job_id = job["JobId"]
    assert re.fullmatch(r"import-[0-9A-Za-z-]+", job_id), f"import job id {job_id!r} has the wrong shape"
    assert job["Status"] == "Created", f"a new import job reports status {job['Status']!r}, not Created"

    refused = _refused(lambda: remote.stop_user_import_job(UserPoolId=pool_id, JobId=job_id))
    assert refused == ("OperationNotEnabledException", _REGION_REFUSAL), (
        f"StopUserImportJob in the replica Region answered {refused!r}"
    )

    # The Region gate comes before the job lookup: an id the pool never issued gets the same answer.
    unknown = "import-" + "0" * 22
    assert unknown != job_id, "the unknown job id collided with the created job"
    unissued = _refused(lambda: remote.stop_user_import_job(UserPoolId=pool_id, JobId=unknown))
    assert unissued == ("OperationNotEnabledException", _REGION_REFUSAL), (
        f"StopUserImportJob for an unissued job id in the replica Region answered {unissued!r}"
    )

    after = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
    assert after["JobId"] == job_id, f"DescribeUserImportJob returned job {after['JobId']!r}"
    assert after["Status"] == "Created", (
        f"the job refused a stop in the replica Region now reports {after['Status']!r}, not Created"
    )

    primary = _refused(lambda: idp.stop_user_import_job(UserPoolId=pool_id, JobId=job_id))
    assert primary == (
        "PreconditionNotMetException", "Job is not running. The specified job has a status of Created"
    ), f"StopUserImportJob in the primary Region answered {primary!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
