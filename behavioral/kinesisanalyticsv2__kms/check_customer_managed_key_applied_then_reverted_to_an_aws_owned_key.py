"""customer-managed-key-applied-then-reverted-to-an-aws-owned-key."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-managed-key-applied-then-reverted-to-an-aws-owned-key"
GROUP = "encryption-at-rest"
SERVICES = ["kinesisanalyticsv2", "kms"]

_SERVICE_PRINCIPALS = [
    "kinesisanalytics.amazonaws.com",
    "infrastructure.kinesisanalytics.amazonaws.com",
]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _key_policy(partition: str, account: str, region: str, app_arn: str) -> str:
    """The account administers the key; the Flink service may use it only for this application."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "FlinkDescribes", "Effect": "Allow",
             "Principal": {"Service": _SERVICE_PRINCIPALS},
             "Action": "kms:DescribeKey", "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
            {"Sid": "FlinkUsesForApplicationState", "Effect": "Allow",
             "Principal": {"Service": _SERVICE_PRINCIPALS},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey",
                        "kms:GenerateDataKeyWithoutPlaintext", "kms:CreateGrant"],
             "Resource": "*",
             "Condition": {"StringEquals": {
                 "kms:EncryptionContext:aws:kinesisanalytics:arn": app_arn}}},
        ],
    })


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_application(kda, app: str, budget_s: float = 240.0) -> None:
    """Delete the application and wait until it no longer describes, so its key outlives it."""
    created = kda.describe_application(ApplicationName=app)["ApplicationDetail"]["CreateTimestamp"]
    kda.delete_application(ApplicationName=app, CreateTimestamp=created)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            kda.describe_application(ApplicationName=app)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"application still describes {budget_s:.0f}s after its delete")
        time.sleep(2)


def _create_application(kda, **kwargs) -> dict:
    """CreateApplication, retried while the new execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return kda.create_application(**kwargs)
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role never became assumable")


def _encryption(detail: dict) -> dict:
    return detail["ApplicationConfigurationDescription"][
        "ApplicationEncryptionConfigurationDescription"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Flink application moved onto a customer managed key and back to an AWS owned key reads
    back each key type per version, the CMK version keeping its key ARN and the revert dropping it.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/manage-cmk-api.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    app = ctx.unique_name("sim2real-xsvc-cmkrev-")
    role = ctx.unique_name("sim2real-xsvc-cmkrev-")
    app_arn = f"arn:{partition}:kinesisanalytics:{ctx.region}:{ctx.account}:application/{app}"

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=_key_policy(partition, ctx.account, ctx.region, app_arn),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn
    ), f"CreateKey returned ARN {key_arn!r}, not a key ARN in this account and Region"

    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    made = _create_application(
        kda,
        ApplicationName=app,
        RuntimeEnvironment="FLINK-1_20",
        ServiceExecutionRole=role_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ApplicationDetail"]
    ctx.on_cleanup(_teardown(lambda: _delete_application(kda, app), "ResourceNotFoundException"))
    assert made["ApplicationARN"] == app_arn, f"application ARN {made['ApplicationARN']!r}"
    assert _encryption(made) == {"KeyType": "AWS_OWNED_KEY"}, (
        f"a new application reads encryption {_encryption(made)!r}, not an AWS owned key")
    v1 = made["ApplicationVersionId"]

    applied = kda.update_application(
        ApplicationName=app,
        CurrentApplicationVersionId=v1,
        ApplicationConfigurationUpdate={"ApplicationEncryptionConfigurationUpdate": {
            "KeyTypeUpdate": "CUSTOMER_MANAGED_KEY", "KeyIdUpdate": key_arn}},
    )["ApplicationDetail"]
    v2 = applied["ApplicationVersionId"]
    assert v2 == v1 + 1, f"applying the key moved the version from {v1} to {v2}, not {v1 + 1}"
    with_key = _encryption(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert with_key == {"KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": key_arn}, (
        f"after applying the key DescribeApplication reads {with_key!r}")

    reverted = kda.update_application(
        ApplicationName=app,
        CurrentApplicationVersionId=v2,
        ApplicationConfigurationUpdate={"ApplicationEncryptionConfigurationUpdate": {
            "KeyTypeUpdate": "AWS_OWNED_KEY"}},
    )["ApplicationDetail"]
    v3 = reverted["ApplicationVersionId"]
    assert v3 == v2 + 1, f"reverting the key moved the version from {v2} to {v3}, not {v2 + 1}"
    now = _encryption(kda.describe_application(ApplicationName=app)["ApplicationDetail"])
    assert now == {"KeyType": "AWS_OWNED_KEY"}, (
        f"after the revert DescribeApplication reads {now!r}, not an AWS owned key alone")

    history = {}
    for version in (v1, v2, v3):
        detail = kda.describe_application_version(
            ApplicationName=app, ApplicationVersionId=version)["ApplicationVersionDetail"]
        history[version] = _encryption(detail)
    assert history == {
        v1: {"KeyType": "AWS_OWNED_KEY"},
        v2: {"KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": key_arn},
        v3: {"KeyType": "AWS_OWNED_KEY"},
    }, f"the version history reads encryption {history!r}"

    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"the key reads {state!r} after the revert, not Enabled"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
