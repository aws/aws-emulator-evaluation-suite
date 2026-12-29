"""dataset-group-role-without-kms-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dataset-group-role-without-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "personalize"]

# The role itself creates the grants the service holds on the key.
_KEY_ACTIONS = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey", "kms:ListGrants", "kms:CreateGrant"]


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


def _refusal(call):
    """(code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted, returning {answer!r}")


def _until(read, ok, *, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _remove_group(pz, arn, budget_s):
    """Delete the group if it exists and wait until it no longer describes."""
    try:
        pz.delete_dataset_group(datasetGroupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def exists():
        try:
            pz.describe_dataset_group(datasetGroupArn=arn)
            return True
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise

    _until(exists, lambda e: not e, budget_s=budget_s, what=f"deleting {arn.rsplit('/', 1)[-1]}")


def _status(pz, arn):
    body = pz.describe_dataset_group(datasetGroupArn=arn)["datasetGroup"]
    if body["status"] == "CREATE FAILED":
        raise AssertionError(f"the control group failed: {body.get('failureReason')!r}")
    return body["status"]


def _group_names(pz, prefix):
    names = []
    for page in pz.get_paginator("list_dataset_groups").paginate():
        names += [g["name"] for g in page["datasetGroups"] if g["name"].startswith(prefix)]
    return sorted(names)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDatasetGroup refuses a roleArn passed without a kmsKeyArn (InvalidInputException) and
    creates no group, while the same role passed with a usable key yields an ACTIVE group.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateDatasetGroup.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    pz = ctx.client("personalize")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    budget_s = max(60.0, min(300.0, left / 4))
    stem = ctx.unique_name("sim2real-xsvc-pzrole-")[:40]

    key = kms.create_key(
        Description="sim2real-xsvc key for a role-bearing dataset group",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "Admins", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "Personalize", "Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": _KEY_ACTIONS, "Resource": "*"},
        ]}),
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda k=key["KeyId"]: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))

    role_name = f"{stem}-role"
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "personalize.amazonaws.com"},
             "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="key-use", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _KEY_ACTIONS, "Resource": key["Arn"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="key-use"), "NoSuchEntity",
    ))

    # The control: the role beside a key it can use is accepted.
    control = f"{stem}-with-key"
    control_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{control}"
    ctx.on_cleanup(lambda a=control_arn: _remove_group(pz, a, budget_s))
    # fixed-wait: the service checks the role's key permissions after the create returns, so the
    # role policy is given time to propagate first; no read can show that it has.
    time.sleep(15)
    pause = 2.0
    for attempt in range(8):
        # A just-created role is refused until IAM has propagated it.
        try:
            pz.create_dataset_group(name=control, roleArn=role_arn, kmsKeyArn=key["Arn"],
                                    tags=[{"tagKey": "sim2real", "tagValue": CHECK}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    _until(lambda: _status(pz, control_arn), lambda s: s == "ACTIVE", budget_s=budget_s,
           what="control group status")

    refused = f"{stem}-role-only"
    refused_arn = f"arn:aws:personalize:{ctx.region}:{ctx.account}:dataset-group/{refused}"
    ctx.on_cleanup(lambda a=refused_arn: _remove_group(pz, a, budget_s))
    got = _refusal(lambda: pz.create_dataset_group(name=refused, roleArn=role_arn))
    assert got == ("InvalidInputException", "Provide a non-empty value for kms key arn for the provided role."), (
        f"a role passed without a key was refused with {got!r}"
    )

    gone = _refusal(lambda: pz.describe_dataset_group(datasetGroupArn=refused_arn))
    assert gone == ("ResourceNotFoundException", f"The given dataset group does not exist: {refused_arn}"), (
        f"describing the refused group gave {gone!r}"
    )
    listed = _group_names(pz, stem)
    assert listed == [control], f"groups listed under the check's prefix: {listed!r}, expected only the control"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
