"""create-stack-replay-key-denied-through-appstream-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-stack-replay-key-denied-through-appstream-rejected'
GROUP = 'agent-access-encryption'
SERVICES = ['appstream', 'kms']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _key_policy(account: str, region: str, deny_via_appstream: bool) -> str:
    root = f"arn:aws:iam::{account}:root"
    statements = [
        {
            "Sid": "AccountAdministers",
            "Effect": "Allow",
            "Principal": {"AWS": root},
            "Action": "kms:*",
            "Resource": "*",
        }
    ]
    if deny_via_appstream:
        statements.append(
            {
                "Sid": "NoDescribeThroughAppStream",
                "Effect": "Deny",
                "Principal": {"AWS": root},
                "Action": "kms:DescribeKey",
                "Resource": "*",
                "Condition": {"StringEquals": {"kms:ViaService": f"appstream.{region}.amazonaws.com"}},
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _bucket_policy(bucket: str, account: str) -> str:
    """AppStream lists the replay bucket on the stack owner's behalf, for this account only."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AppStreamListsReplayBucket",
            "Effect": "Allow",
            "Principal": {"Service": "appstream.amazonaws.com"},
            "Action": "s3:ListBucket",
            "Resource": f"arn:aws:s3:::{bucket}",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _agent_access(key_arn: str, bucket: str) -> dict:
    return {
        "S3BucketArn": f"arn:aws:s3:::{bucket}",
        "Settings": [{"AgentAction": "COMPUTER_VISION", "Permission": "ENABLED"}],
        "ScreenResolution": "W_1280xH_720",
        "ScreenImageFormat": "PNG",
        "ReplaySessionEnabled": True,
        "KmsKeyArn": key_arn,
    }


def _stack_names(appstream) -> set[str]:
    names, token = set(), None
    for _ in range(20):
        page = appstream.describe_stacks(**({"NextToken": token} if token else {}))
        names.update(s["Name"] for s in page.get("Stacks", []))
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("DescribeStacks kept paging past 20 pages")


def _stack_gone(appstream, name: str) -> None:
    appstream.delete_stack(Name=name)
    for _ in range(20):
        try:
            appstream.describe_stacks(Names=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"stack {name} still listed after its delete")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key policy denying DescribeKey only through AppStream makes CreateStack refuse the replay
    key, though the caller reads the key directly; lifting the deny lets the same create succeed.

    Reference: https://docs.aws.amazon.com/appstream2/latest/developerguide/agent-access-replay-session-encryption.html
    """
    kms = ctx.client("kms")
    appstream = ctx.client("appstream")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-stk-")
    bucket = ctx.unique_name("sim2real-xsvc-replay-").lower()

    key_arn = kms.create_key(
        Description=f"sim2real-xsvc {CHECK}",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Policy=_key_policy(ctx.account, ctx.region, deny_via_appstream=True),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
        "NotFoundException",
    ))

    # S3 refuses a LocationConstraint that names us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_bucket_policy(bucket, ctx.account))

    direct = kms.describe_key(KeyId=key_arn)["KeyMetadata"]
    assert (direct["KeyState"], direct["KeySpec"]) == ("Enabled", "SYMMETRIC_DEFAULT"), (
        f"a direct DescribeKey by the same caller read {direct['KeyState']!r}/{direct['KeySpec']!r}"
    )

    def create():
        return appstream.create_stack(
            Name=stack, AgentAccessConfig=_agent_access(key_arn, bucket), Tags={"sim2real": CHECK}
        )

    # Registered before the first create: a wrongly accepted create still gets deleted.
    ctx.on_cleanup(_teardown(lambda s=stack: _stack_gone(appstream, s), "ResourceNotFoundException"))
    def denied(answer: tuple[str, str]) -> bool:
        code, message = answer
        return (code == "AccessDeniedException" and "kms:DescribeKey permission" in message
                and key_arn in message)

    got = _refusal(create)
    assert denied(got), (
        f"CreateStack with a key the caller may not describe through AppStream answered {got!r}"
    )
    listed = _stack_names(appstream)
    assert stack not in listed, "the refused CreateStack left its stack in DescribeStacks"

    kms.put_key_policy(
        KeyId=key_arn, PolicyName="default",
        Policy=_key_policy(ctx.account, ctx.region, deny_via_appstream=False),
    )
    # A key policy change reaches every KMS host within seconds; retry the refusal only.
    for attempt in range(8):
        try:
            create()
            break
        except ClientError as exc:
            still = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not denied(still) or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    assert stack in _stack_names(appstream), "the accepted CreateStack is missing from DescribeStacks"
    stored = appstream.describe_stacks(Names=[stack])["Stacks"][0].get("AgentAccessConfig", {})
    assert stored.get("KmsKeyArn") == key_arn, (
        f"the created stack holds replay key {stored.get('KmsKeyArn')!r}, not the key it was given"
    )
    assert stored.get("S3BucketArn") == f"arn:aws:s3:::{bucket}", (
        f"the created stack names replay bucket {stored.get('S3BucketArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
