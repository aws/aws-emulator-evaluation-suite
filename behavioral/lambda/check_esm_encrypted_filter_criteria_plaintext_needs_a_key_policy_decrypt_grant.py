"""esm-encrypted-filter-criteria-plaintext-needs-a-key-policy-decrypt-grant."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "esm-encrypted-filter-criteria-plaintext-needs-a-key-policy-decrypt-grant"
GROUP = "encryption"
SERVICES = ["lambda"]

_PATTERN = json.dumps({"body": {"route": ["ledger-close"]}})
_FILTER = {"Filters": [{"Pattern": _PATTERN}]}
_TAG = {"sim2real": CHECK}

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", "def handler(event, context):\n    return None\n")
    return buf.getvalue()


def _key_policy(ctx, readers: list[str]) -> str:
    """The account administers the key but may not Decrypt; Lambda and ``readers`` may."""
    statements = [
        {"Sid": "AccountAdministersButCannotDecrypt", "Effect": "Allow",
         "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "NotAction": "kms:Decrypt", "Resource": "*"},
        {"Sid": "LambdaServiceUsesKey", "Effect": "Allow",
         "Principal": {"Service": f"lambda.{ctx.region}.amazonaws.com"},
         "Action": ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], "Resource": "*"},
    ]
    if readers:
        statements.append({"Sid": "NamedReadersDecrypt", "Effect": "Allow",
                           "Principal": {"AWS": readers},
                           "Action": ["kms:Decrypt", "kms:DescribeKey"], "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _retry_propagation(call, code: str, budget: int = 10):
    """Run ``call`` again while a principal created moments ago is still unknown (``code``)."""
    delay = 2.0
    for attempt in range(budget):
        try:
            return call()
        except ClientError as exc:
            if attempt == budget - 1 or exc.response["Error"]["Code"] != code:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _reader_role(ctx, iam, label: str) -> tuple[str, str]:
    """A role of this check that this account's principals may assume; ``(name, arn)``."""
    name = ctx.unique_name(f"sim2real-fckms-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _grant_reader(ctx, iam, name: str, key_arn: str) -> None:
    """The same IAM grant on both readers: read and delete mappings, decrypt with the key."""
    iam.put_role_policy(RoleName=name, PolicyName="mapping-reader", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["lambda:GetEventSourceMapping", "lambda:DeleteEventSourceMapping"],
             "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:event-source-mapping:*"},
            {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:DescribeKey"],
             "Resource": key_arn},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="mapping-reader"),
        "NoSuchEntity"))


def _assumed_lambda(ctx, role_arn: str):
    """A Lambda client signed as ``role_arn``, and the assumed-role ARN it calls as."""
    sts = ctx.client("sts")
    assumed = _retry_propagation(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="mapping-reader"),
        "AccessDenied")
    creds = assumed["Credentials"]
    return ctx.client("lambda", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    }), assumed["AssumedRoleUser"]["Arn"]


def _read_as(client, uuid: str, budget_s: float = 90.0) -> dict:
    """GetEventSourceMapping as an assumed role, past the role's own IAM propagation."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            return client.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or \
                    time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _delete_mapping(lam, uuid: str, budget_s: float = 120.0) -> None:
    """Delete the mapping if it is still there, then wait until it no longer reads."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"event source mapping still readable after {budget_s}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Of two callers with the same IAM grant, only the one the key policy lets Decrypt reads an
    event source mapping's encrypted FilterCriteria in plaintext; once the key policy names the
    other, its GetEventSourceMapping and DeleteEventSourceMapping answers carry the plaintext.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    fn = ctx.unique_name("sim2real-fckms-fn-")
    exec_role = ctx.unique_name("sim2real-fckms-exec-")

    granted_name, granted_arn = _reader_role(ctx, iam, "yes")
    plain_name, plain_arn = _reader_role(ctx, iam, "no")

    key_arn = _retry_propagation(lambda: kms.create_key(
        Description=f"sim2real {CHECK}", Policy=_key_policy(ctx, [granted_arn]),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    ), "MalformedPolicyDocumentException")["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))
    _grant_reader(ctx, iam, granted_name, key_arn)
    _grant_reader(ctx, iam, plain_name, key_arn)

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-fckms-q-"),
                                 tags=_TAG)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    exec_arn = iam.create_role(
        RoleName=exec_role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=exec_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=exec_role, PolicyName="own-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": queue_arn, "Action": [
            "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=exec_role, PolicyName="own-queue"),
        "NoSuchEntity"))

    _retry_propagation(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=exec_arn, Handler="main.handler",
        Code={"ZipFile": _package()}, Timeout=10, MemorySize=128, Tags=_TAG,
    ), "InvalidParameterValueException")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The execution role's queue permissions are checked at create; retry while they propagate.
    uuid = _retry_propagation(lambda: lam.create_event_source_mapping(
        FunctionName=fn, EventSourceArn=queue_arn, Enabled=False, BatchSize=1,
        FilterCriteria=_FILTER, KMSKeyArn=key_arn, Tags=_TAG,
    ), "InvalidParameterValueException")["UUID"]
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(lam, u))

    granted, _ = _assumed_lambda(ctx, granted_arn)
    plain, plain_caller = _assumed_lambda(ctx, plain_arn)

    seen = _read_as(granted, uuid)
    assert seen.get("FilterCriteria") == _FILTER and seen["KMSKeyArn"] == key_arn, (
        f"the key-policy reader saw FilterCriteria {seen.get('FilterCriteria')!r}, "
        f"error {seen.get('FilterCriteriaError')!r}"
    )
    assert "FilterCriteriaError" not in seen, (
        f"the key-policy reader also got FilterCriteriaError {seen['FilterCriteriaError']!r}"
    )

    hidden = _read_as(plain, uuid)
    assert "FilterCriteria" not in hidden, (
        f"a caller the key policy does not let Decrypt saw FilterCriteria "
        f"{hidden['FilterCriteria']!r}"
    )
    denial = (
        "Lambda was unable to decrypt your filter criteria because the KMS access was denied. "
        "Please check your KMS permissions. KMS Exception: AccessDeniedException KMS Message: "
        f"User: {plain_caller} is not authorized to perform: kms:Decrypt on resource: {key_arn} "
        "because no resource-based policy allows the kms:Decrypt action"
    )
    assert hidden.get("FilterCriteriaError") == {
        "ErrorCode": "AccessDeniedException", "Message": denial}, (
        f"the undecryptable read carried FilterCriteriaError {hidden.get('FilterCriteriaError')!r}"
    )
    assert hidden["UUID"] == uuid and hidden["KMSKeyArn"] == key_arn, (
        f"the undecryptable read named key {hidden.get('KMSKeyArn')!r}"
    )

    kms.put_key_policy(KeyId=key_arn, PolicyName="default",
                       Policy=_key_policy(ctx, [granted_arn, plain_arn]))
    deadline = time.monotonic() + 120.0
    while True:
        now = plain.get_event_source_mapping(UUID=uuid)
        if now.get("FilterCriteria") == _FILTER:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"120s after the key policy named the second caller it still read "
                f"FilterCriteria {now.get('FilterCriteria')!r}, "
                f"error {now.get('FilterCriteriaError')!r}"
            )
        time.sleep(2)

    dropped = plain.delete_event_source_mapping(UUID=uuid)
    assert dropped.get("FilterCriteria") == _FILTER and dropped["UUID"] == uuid, (
        f"the DeleteEventSourceMapping answer carried FilterCriteria "
        f"{dropped.get('FilterCriteria')!r}, error {dropped.get('FilterCriteriaError')!r}"
    )

    deadline = time.monotonic() + 120.0
    while True:
        try:
            left = lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            err = exc.response["Error"]
            got = (err["Code"], err.get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted mapping still reads as {left['State']!r} after 120s")
        time.sleep(2)
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"reading the deleted mapping gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
