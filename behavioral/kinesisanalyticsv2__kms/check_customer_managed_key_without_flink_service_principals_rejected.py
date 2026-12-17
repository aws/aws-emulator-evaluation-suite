"""customer-managed-key-without-flink-service-principals-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "customer-managed-key-without-flink-service-principals-rejected"
GROUP = "encryption-at-rest"
SERVICES = ["kinesisanalyticsv2", "kms"]

_FLINK = ["kinesisanalytics.amazonaws.com", "infrastructure.kinesisanalytics.amazonaws.com"]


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


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _admin_only(partition: str, account: str) -> dict:
    return {"Sid": "AccountAdministers", "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": "kms:*", "Resource": "*"}


def _flink_statements(account: str, app_arn: str) -> list[dict]:
    return [
        {"Sid": "FlinkDescribes", "Effect": "Allow", "Principal": {"Service": _FLINK},
         "Action": "kms:DescribeKey", "Resource": "*",
         "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        {"Sid": "FlinkUsesForApplicationState", "Effect": "Allow", "Principal": {"Service": _FLINK},
         "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext",
                    "kms:CreateGrant"],
         "Resource": "*",
         "Condition": {"StringEquals": {"kms:EncryptionContext:aws:kinesisanalytics:arn": app_arn}}},
    ]


def _schedule_key_deletion(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_application(kda, app: str, budget_s: float = 240.0) -> None:
    """Delete the application, then wait until it is gone so the key is retired after it."""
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


def _new_application(kda, **kwargs) -> dict:
    """CreateApplication, retried while the execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return kda.create_application(**kwargs)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("the execution role never became assumable")


def _detail(kda, app: str) -> dict:
    return kda.describe_application(ApplicationName=app)["ApplicationDetail"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateApplication refuses a customer managed key whose key policy grants the Flink service
    principals nothing, leaves the application on its AWS owned key, and accepts the same key once
    the policy names them.

    Reference: https://docs.aws.amazon.com/managed-flink/latest/java/manage-cmk-api.html
    """
    kda = ctx.client("kinesisanalyticsv2")
    kms = ctx.client("kms")
    iam = ctx.client("iam")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    app = ctx.unique_name("sim2real-xsvc-cmkpol-")
    role = ctx.unique_name("sim2real-xsvc-cmkpol-")
    app_arn = f"arn:{partition}:kinesisanalytics:{ctx.region}:{ctx.account}:application/{app}"

    key = kms.create_key(
        Description=f"sim2real {CHECK}",
        Policy=json.dumps({"Version": "2012-10-17",
                           "Statement": [_admin_only(partition, ctx.account)]}),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:{partition}:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn
    ), f"CreateKey returned ARN {key_arn!r}"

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

    made = _new_application(
        kda, ApplicationName=app, RuntimeEnvironment="FLINK-1_20", ServiceExecutionRole=role_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_application(kda, app), "ResourceNotFoundException"))
    version = made["ApplicationVersionId"]
    use_key = {"ApplicationEncryptionConfigurationUpdate": {
        "KeyTypeUpdate": "CUSTOMER_MANAGED_KEY", "KeyIdUpdate": key_arn}}

    def apply_key():
        return kda.update_application(ApplicationName=app, CurrentApplicationVersionId=version,
                                      ApplicationConfigurationUpdate=use_key)

    refusal = (
        "AccessDeniedException",
        "Insufficient permissions to access KMS key, key does not exist, key is disabled or key "
        f'is pending deletion: "{key_arn}"',
    )
    got = _error(apply_key)
    assert got == refusal, f"a key the Flink service may not use was answered {got!r}"

    after = _detail(kda, app)
    assert after["ApplicationVersionId"] == version, (
        f"the refused update moved the version to {after['ApplicationVersionId']}")
    enc = after["ApplicationConfigurationDescription"]["ApplicationEncryptionConfigurationDescription"]
    assert enc == {"KeyType": "AWS_OWNED_KEY"}, f"after the refusal the application reads {enc!r}"

    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [_admin_only(partition, ctx.account), *_flink_statements(ctx.account, app_arn)],
    }))
    # A key policy change reaches the service after a short propagation delay.
    for attempt in range(10):
        try:
            applied = apply_key()["ApplicationDetail"]
            break
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if seen != refusal or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    assert applied["ApplicationVersionId"] == version + 1, (
        f"the accepted update minted version {applied['ApplicationVersionId']}, not {version + 1}")
    enc = _detail(kda, app)["ApplicationConfigurationDescription"][
        "ApplicationEncryptionConfigurationDescription"]
    assert enc == {"KeyType": "CUSTOMER_MANAGED_KEY", "KeyId": key_arn}, (
        f"once the policy names the Flink principals the application reads {enc!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
