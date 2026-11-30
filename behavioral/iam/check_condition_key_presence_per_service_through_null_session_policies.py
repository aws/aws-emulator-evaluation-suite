"""condition-key-presence-per-service-through-null-session-policies."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "condition-key-presence-per-service-through-null-session-policies"
GROUP = "overly-permissive"
SERVICES = ["iam"]

_PACE_S = 2
_WAIT_S = 300.0
_STREAK = 3
_FRESH_CREDENTIAL_CODES = frozenset({"InvalidClientTokenId", "SignatureDoesNotMatch"})
_POLICY = "sim2real-behav-keys-policy"

# The global keys probed, and whether each is in the request context of a direct signed call.
# A session policy denies everything when the key is absent (Null true), so a key's absence shows
# as an explicit session-policy deny on every probe, and its presence as the probe succeeding.
_PRESENT = {
    "aws:SourceIp": True,
    "aws:SecureTransport": True,
    "aws:PrincipalOrgID": True,
    "aws:ResourceOrgID": True,
    "aws:ViaAWSService": True,
    "aws:CalledVia": False,
}
_PROBES = ("dynamodb:DescribeTable", "sqs:GetQueueAttributes", "sqs:ListQueues",
           "s3:ListBucket", "kms:DescribeKey", "lambda:GetAccountSettings")


# AWS may append where to read a denial's full authorization details; the decision's own wording
# ends before that suffix, which carries a per-request id.
_DETAILS = re.compile(r"\. Go to https://\S+ for complete details, or call the "
                      r"GetRequestAuthorizationDetails API with the following authorization id: \S+$")


def _plain(message):
    """A denial message without the per-request authorization-details suffix."""
    return _DETAILS.sub("", message) if message else message


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A direct signed call to DynamoDB, SQS (also ListQueues), S3, KMS and Lambda carries
    aws:SourceIp, aws:SecureTransport, aws:PrincipalOrgID, aws:ResourceOrgID and aws:ViaAWSService
    but not aws:CalledVia, shown by a session policy denying when each key is Null.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    account, region = ctx.account, ctx.region
    iam, kms, ddb = ctx.client("iam"), ctx.client("kms"), ctx.client("dynamodb")
    sqs, s3 = ctx.client("sqs"), ctx.client("s3")

    # The key's scheduled deletion is registered first, so it runs after every other teardown.
    time.sleep(_PACE_S)  # pacing between mutating calls
    key_arn = kms.create_key(Description="sim2real key presence probe",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))

    role_name = ctx.unique_name("sim2real-behav-keys-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # Allow-all, so only the session policies decide; created before the resources, so it has
    # reached every service by the time the probes start.
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    time.sleep(_PACE_S)  # pacing between mutating calls
    iam.put_role_policy(RoleName=role_name, PolicyName=_POLICY, PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_POLICY),
                             "NoSuchEntity"))

    table = ctx.unique_name("sim2real-behav-keys-")
    time.sleep(_PACE_S)  # pacing between mutating calls
    ddb.create_table(TableName=table, BillingMode="PAY_PER_REQUEST",
                     AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                     KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             "ResourceNotFoundException"))
    table_arn = f"arn:aws:dynamodb:{region}:{account}:table/{table}"

    queue = ctx.unique_name("sim2real-behav-keys-")
    time.sleep(_PACE_S)  # pacing between mutating calls
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = f"arn:aws:sqs:{region}:{account}:{queue}"

    bucket = ctx.unique_name("sim2real-behav-keys-").lower()
    time.sleep(_PACE_S)  # pacing between mutating calls
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    time.sleep(_PACE_S)  # pacing between mutating calls
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    _wait_active(ctx, ddb, table)

    def probes(creds):
        c = {s: ctx.client(s, creds=creds) for s in ("dynamodb", "sqs", "s3", "kms", "lambda")}
        return {
            "dynamodb:DescribeTable": lambda: c["dynamodb"].describe_table(TableName=table),
            "sqs:GetQueueAttributes": lambda: c["sqs"].get_queue_attributes(
                QueueUrl=url, AttributeNames=["QueueArn"]),
            "sqs:ListQueues": lambda: c["sqs"].list_queues(QueueNamePrefix=queue),
            "s3:ListBucket": lambda: c["s3"].list_objects_v2(Bucket=bucket, MaxKeys=1),
            "kms:DescribeKey": lambda: c["kms"].describe_key(KeyId=key_arn),
            "lambda:GetAccountSettings": lambda: c["lambda"].get_account_settings(),
        }

    allow_all = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    # Positive control: a session under the allow-all session policy alone passes every probe, once
    # the role's policy is in effect.
    control_probes = probes(_session(ctx, role_arn, "sim2real-control",
                                     {"Version": "2012-10-17", "Statement": [allow_all]}))
    last = {}

    def control_passes():
        last.update({p: _outcome(ctx, fn) for p, fn in control_probes.items()})
        return all(v == ("OK", None) for v in last.values())

    try:
        _wait_streak(ctx, control_passes, "every probe allowed for the control session")
    except AssertionError as exc:
        refused = {p: v for p, v in last.items() if v != ("OK", None)}
        raise AssertionError(f"{exc}; still refused: {refused!r}".replace(account, "<account>")) from exc
    control = {p: _outcome(ctx, fn) for p, fn in control_probes.items()}

    observed = {}
    for key in _PRESENT:
        deny_absent = {"Effect": "Deny", "Action": "*", "Resource": "*",
                       "Condition": {"Null": {key: "true"}}}
        session_name = "sim2real-" + key.split(":", 1)[1].lower()
        doc = {"Version": "2012-10-17", "Statement": [allow_all, deny_absent]}
        for probe, fn in probes(_session(ctx, role_arn, session_name, doc)).items():
            observed[(key, probe)] = _outcome(ctx, fn, retry_fresh=True)

    resources = {"dynamodb:DescribeTable": table_arn, "sqs:GetQueueAttributes": queue_arn,
                 "sqs:ListQueues": f"arn:aws:sqs:{region}:{account}:",
                 "s3:ListBucket": bucket_arn, "kms:DescribeKey": key_arn,
                 "lambda:GetAccountSettings": "*"}
    want = {}
    for key, present in _PRESENT.items():
        caller = f"arn:aws:sts::{account}:assumed-role/{role_name}/sim2real-"
        caller += key.split(":", 1)[1].lower()
        for probe in _PROBES:
            want[(key, probe)] = ("OK", None) if present else _session_deny(
                probe, caller, resources[probe])
    assert control == {p: ("OK", None) for p in _PROBES}, (
        f"the control session must pass every probe; got {control!r}"
    )
    # Only the mismatches, with the account abbreviated, so every one fits the report.
    wrong = [f"{k}: got {observed[k]!r}" for k in want if observed[k] != want[k]]
    text = "; ".join(wrong).replace(f"arn:aws:sts::{account}:assumed-role/{role_name}/", "<role>/")
    for arn, short in ((table_arn, "<table>"), (queue_arn, "<queue>"), (key_arn, "<key>"),
                       (bucket_arn, "<bucket>")):
        text = text.replace(arn, short)
    assert not wrong, text.replace(account, "<account>")


def _session_deny(probe: str, caller: str, resource: str):
    """The code and message of a probe refused by an explicit deny in a session policy."""
    service, action = probe.split(":", 1)
    shown = {"sqs": f"sqs:{action.lower()}"}.get(service, probe)
    code = {"dynamodb": "AccessDeniedException", "kms": "AccessDeniedException",
            "lambda": "AccessDeniedException"}.get(service, "AccessDenied")
    # S3 quotes the resource ARN in its denial; the other services do not.
    shown_resource = f'"{resource}"' if service == "s3" else resource
    return code, (f"User: {caller} is not authorized to perform: {shown} on resource: "
                  f"{shown_resource} with an explicit deny in a session policy")


def _wait_active(ctx, ddb, table: str) -> None:
    deadline = time.monotonic() + _limit(ctx, 180.0)
    while ddb.describe_table(TableName=table)["Table"]["TableStatus"] != "ACTIVE":
        if time.monotonic() >= deadline:
            raise AssertionError(f"table not ACTIVE within 180s: {table!r}")
        time.sleep(2)


def _limit(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, or less when the runner stops the check sooner."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _outcome(ctx, fn, *, retry_fresh: bool = True):
    """("OK", None) on success, else (code, message); propagating credentials are retried."""
    deadline = time.monotonic() + _limit(ctx, 60.0)
    while True:
        try:
            fn()
        except ClientError as exc:
            err = exc.response.get("Error", {})
            fresh = err.get("Code") in _FRESH_CREDENTIAL_CODES
            if retry_fresh and fresh and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return err.get("Code"), _plain(err.get("Message", ""))
        return "OK", None


def _wait_streak(ctx, probe, what: str) -> None:
    """Return once probe() holds several times in a row; fail naming what never held."""
    deadline = time.monotonic() + _limit(ctx, _WAIT_S)
    run = 0
    while True:
        run = run + 1 if probe() else 0
        if run >= _STREAK:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not observed within {_WAIT_S}s")
        time.sleep(2)


def _session(ctx, role_arn: str, name: str, policy: dict) -> dict:
    """Credentials of one session of role_arn under a session policy (assumed once)."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _limit(ctx, 90.0)
    time.sleep(_PACE_S)  # pacing between sessions
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=name,
                                Policy=json.dumps(policy))["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        time.sleep(_PACE_S)  # pacing between mutating calls
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
