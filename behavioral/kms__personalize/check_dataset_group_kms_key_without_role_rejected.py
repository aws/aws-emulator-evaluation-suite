"""dataset-group-kms-key-without-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-group-kms-key-without-role-rejected"
GROUP = "encryption"
SERVICES = ["kms", "personalize"]

# The role itself creates the grants the service holds on the key.
_USE = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey", "kms:ListGrants", "kms:CreateGrant"]


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call):
    """The (code, message) pair ``call`` is refused with; acceptance raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"accepted, not refused: {result!r}")


def _poll(read, stop_when, *, limit_s, what):
    end = time.monotonic() + limit_s
    while True:
        current = read()
        if stop_when(current):
            return current
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not settle in {limit_s:.0f}s (last {current!r})")
        time.sleep(2.0)


def _found(pz, arn):
    try:
        pz.describe_dataset_group(datasetGroupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _delete_group(pz, arn, limit_s):
    """Delete the group, if any, then wait until it is no longer found."""
    try:
        pz.delete_dataset_group(datasetGroupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll(lambda: _found(pz, arn), lambda f: not f, limit_s=limit_s, what="group deletion")


def _active(pz, arn):
    group = pz.describe_dataset_group(datasetGroupArn=arn)["datasetGroup"]
    if group["status"] == "CREATE FAILED":
        raise AssertionError(f"control group CREATE FAILED: {group.get('failureReason')!r}")
    return group


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDatasetGroup refuses a kmsKeyArn passed without a roleArn (InvalidInputException) and
    creates no group, while the same key passed with a role that can use it yields an ACTIVE group.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDatasetGroup.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    pz = ctx.client("personalize")
    remaining = ctx.time_left()
    remaining = 600.0 if remaining is None else remaining
    limit_s = max(60.0, min(300.0, remaining / 4))
    base = ctx.unique_name("sim2real-xsvc-pzkey-")[:40]

    key = kms.create_key(
        Description="sim2real-xsvc key offered to a dataset group",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "Root", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "Service", "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": _USE, "Resource": "*"},
        ]}),
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))
    key_arn = key["Arn"]

    # The refusal needs no role, so it is asserted before any role exists.
    lone = f"{base}-key-only"
    lone_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{lone}"
    ctx.on_cleanup(lambda a=lone_arn: _delete_group(pz, a, limit_s))
    got = _rejection(lambda: pz.create_dataset_group(name=lone, kmsKeyArn=key_arn))
    assert got == ("InvalidInputException", "Please provide a valid Role ARN"), (
        f"a key passed without a role was refused with {got!r}"
    )
    absent = _rejection(lambda: pz.describe_dataset_group(datasetGroupArn=lone_arn))
    assert absent == ("ResourceNotFoundException", f"The given dataset group does not exist: {lone_arn}"), (
        f"describing the refused group gave {absent!r}"
    )

    role_name = f"{base}-svc"
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="key", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _USE, "Resource": key_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="key"), "NoSuchEntity",
    ))

    # The same key, now with the role beside it, is accepted.
    paired = f"{base}-key-and-role"
    paired_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{paired}"
    ctx.on_cleanup(lambda a=paired_arn: _delete_group(pz, a, limit_s))
    # fixed-wait: the service checks the role's key permissions after the create returns, so the
    # role policy is given time to propagate first; no read can show that it has.
    time.sleep(15)
    wait = 2.0
    for attempt in range(8):
        # A just-created role is refused until IAM has propagated it.
        try:
            pz.create_dataset_group(name=paired, kmsKeyArn=key_arn, roleArn=role_arn,
                                    tags=[{"tagKey": "sim2real", "tagValue": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 20.0)
    group = _poll(lambda: _active(pz, paired_arn), lambda g: g["status"] == "ACTIVE",
                  limit_s=limit_s, what="the paired group")
    assert (group["kmsKeyArn"], group["roleArn"]) == (key_arn, role_arn), (
        f"the paired group describes key and role as {(group.get('kmsKeyArn'), group.get('roleArn'))!r}"
    )
    still = _found(pz, lone_arn)
    assert still is False, "the refused key-only group exists after the paired group was created"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
