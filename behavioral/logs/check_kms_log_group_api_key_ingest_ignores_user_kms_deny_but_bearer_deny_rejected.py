"""kms-log-group-api-key-ingest-ignores-user-kms-deny-but-bearer-deny-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kms-log-group-api-key-ingest-ignores-user-kms-deny-but-bearer-deny-rejected"
GROUP = "bearer-token-kms"
SERVICES = ["logs"]

_TAG = {"sim2real": CHECK}
_USER_POLICY = "ingest-with-api-key"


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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion is accepted only once read so."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_user(iam, user: str) -> None:
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        iam.delete_user_policy(UserName=user, PolicyName=name)
    iam.delete_user(UserName=user)


def _user_policy(*, deny_bearer: bool) -> str:
    """Ingest through an API key, every KMS action denied, and optionally the API key itself."""
    statements = [
        {"Effect": "Allow", "Action": ["logs:CallWithBearerToken", "logs:PutLogEvents"],
         "Resource": "*"},
        {"Effect": "Deny", "Action": "kms:*", "Resource": "*"},
    ]
    if deny_bearer:
        statements.append({"Effect": "Deny", "Action": "logs:CallWithBearerToken", "Resource": "*"})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _post_event(ctx, token: str, group: str, stream: str, message: str) -> tuple[int | None, str]:
    """POST one HLC event with the API key; ``(None, reason)`` when no HTTP answer came back."""
    query = urllib.parse.urlencode({"logGroup": group, "logStream": stream})
    url = f"{ctx.client('logs').meta.endpoint_url.rstrip('/')}/services/collector/event?{query}"
    body = json.dumps({"event": message, "time": round(time.time(), 3)}).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, f"no answer: {type(exc).__name__}"


def _post_until(ctx, token, group, stream, message_for, done, what: str) -> tuple[int, str, str]:
    """Send a fresh event until ``done(status)``; IAM changes reach the endpoint after a lag.

    Returns the status, body and message of the send that ended the wait.
    """
    left = ctx.time_left()
    deadline = time.monotonic() + (150.0 if left is None else max(5.0, min(150.0, left - 90)))
    delay = 1.0
    attempt = 0
    while True:
        attempt += 1
        message = message_for(attempt)
        status, body = _post_event(ctx, token, group, stream, message)
        if status is not None and done(status):
            return status, body, message
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last answer was status {status!r}, body {body[:200]!r}")
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _await_message(ctx, logs, group: str, stream: str, want: str) -> list[str]:
    """Read the stream until ``want`` is stored; ingested events are readable after a short lag."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    while True:
        got = [e["message"] for e in logs.get_log_events(
            logGroupName=group, logStreamName=stream, startFromHead=True)["events"]]
        if any(want in m for m in got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{want!r} never reached {stream!r}; the stream holds {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An API key ingests into a KMS-encrypted log group even when its IAM user is denied every KMS
    action, since the log group's key grant is the service's; a Deny on logs:CallWithBearerToken
    refuses the same send until the Deny is removed.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_HTTP_Endpoints_BearerTokenAuth.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    sealed = ctx.unique_name("sim2real-apikey-kms-lg-")
    plain = ctx.unique_name("sim2real-apikey-plain-lg-")
    stream = "ingest"
    sealed_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{sealed}"

    key_policy = {"Version": "2012-10-17", "Statement": [
        {"Sid": "AccountAdmin", "Effect": "Allow",
         "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
         "Action": "kms:*", "Resource": "*"},
        {"Sid": "LogsUseForOneGroup", "Effect": "Allow",
         "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
         "Action": ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*",
                    "kms:Describe*"],
         "Resource": "*",
         "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": sealed_arn}}},
    ]}
    key = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(key_policy),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda k=key["KeyId"]: _schedule_key_deletion(kms, k))
    key_arn = key["Arn"]

    logs.create_log_group(logGroupName=sealed, kmsKeyId=key_arn, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=sealed),
                             "ResourceNotFoundException"))
    logs.create_log_group(logGroupName=plain, tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=plain),
                             "ResourceNotFoundException"))
    for group in (sealed, plain):
        logs.create_log_stream(logGroupName=group, logStreamName=stream)
        logs.put_bearer_token_authentication(logGroupIdentifier=group,
                                             bearerTokenAuthenticationEnabled=True)
    listed = logs.describe_log_groups(logGroupNamePrefix=sealed)["logGroups"]
    stored_key = [g.get("kmsKeyId") for g in listed if g["logGroupName"] == sealed]
    assert stored_key == [key_arn], f"the encrypted group reports kmsKeyId {stored_key!r}"

    user = ctx.unique_name("sim2real-apikey-kms-user-")
    user_arn = iam.create_user(UserName=user, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_user(iam, user), "NoSuchEntity"))
    assert user_arn == f"arn:{partition}:iam::{ctx.account}:user/{user}", "unexpected user ARN form"
    iam.put_user_policy(UserName=user, PolicyName=_USER_POLICY,
                        PolicyDocument=_user_policy(deny_bearer=False))
    cred = iam.create_service_specific_credential(
        UserName=user, ServiceName="logs.amazonaws.com")["ServiceSpecificCredential"]
    ctx.on_cleanup(_teardown(
        lambda c=cred["ServiceSpecificCredentialId"]: iam.delete_service_specific_credential(
            UserName=user, ServiceSpecificCredentialId=c), "NoSuchEntity"))
    token = cred.get("ServiceCredentialSecret") or ""
    assert len(token) >= 20, f"the API key secret has {len(token)} characters"
    run_id = ctx.unique_name("r-")

    # The unencrypted twin proves the key is honoured before the encrypted group is judged.
    status, body, control_msg = _post_until(
        ctx, token, plain, stream, lambda n: f"plain-control {run_id} {n}#",
        lambda s: s == 200, "the unencrypted twin never accepted the API key")
    status, body, kms_denied_msg = _post_until(
        ctx, token, sealed, stream, lambda n: f"sealed-kms-denied {run_id} {n}#",
        lambda s: s == 200, "the KMS group never accepted a user denied kms:*")
    _await_message(ctx, logs, sealed, stream, kms_denied_msg)
    _await_message(ctx, logs, plain, stream, control_msg)

    iam.put_user_policy(UserName=user, PolicyName=_USER_POLICY,
                        PolicyDocument=_user_policy(deny_bearer=True))
    status, body, refused_msg = _post_until(
        ctx, token, sealed, stream, lambda n: f"sealed-bearer-denied {run_id} {n}#",
        lambda s: s != 200, "a Deny on logs:CallWithBearerToken never refused the API key")
    assert status == 403, f"with the API key denied the KMS group answered {status!r}"
    refusal = json.loads(body)
    want = (f"User: {user_arn} is not authorized to perform: logs:CallWithBearerToken on resource: "
            f"{sealed_arn}:log-stream:{stream} with an explicit deny in an identity-based policy")
    assert refusal.get("Message") == want, (
        f"refusal message was {str(refusal.get('Message')).replace(ctx.account, '<account>')!r}")
    assert sorted(refusal) == ["Context", "Message"], f"refusal body has keys {sorted(refusal)!r}"

    iam.put_user_policy(UserName=user, PolicyName=_USER_POLICY,
                        PolicyDocument=_user_policy(deny_bearer=False))
    status, body, restored_msg = _post_until(
        ctx, token, sealed, stream, lambda n: f"sealed-restored {run_id} {n}#",
        lambda s: s == 200, "removing the Deny never restored ingest into the KMS group")
    sealed_msgs = _await_message(ctx, logs, sealed, stream, restored_msg)
    assert not any(refused_msg in m for m in sealed_msgs), (
        f"the refused event {refused_msg!r} was stored: {sealed_msgs!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
