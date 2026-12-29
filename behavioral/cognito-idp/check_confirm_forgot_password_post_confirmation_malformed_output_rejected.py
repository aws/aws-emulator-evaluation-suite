"""confirm-forgot-password-post-confirmation-malformed-output-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import struct
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "confirm-forgot-password-post-confirmation-malformed-output-rejected"
GROUP = "password-recovery"
SERVICES = ["cognito-idp"]

_OLD_PASSWORD = "Ub6&yHr3#nWq8eLz"
_NEW_PASSWORD = "Gt9!cJm4$vPx2kRa"
_THIRD_PASSWORD = "Pw3^sDf7&bNy5hQe"
_MAILBOX = "success@simulator.amazonses.com"
_BAD_OUTPUT = ("InvalidLambdaResponseException", "Unrecognizable lambda output")
_LOG_REAP_WAIT_S = 60.0
_CODE_WAIT_S = 90.0
_POOL_GONE_WAIT_S = 120.0

# Mails go to the queue as the encrypted code; a post-confirmation answer is malformed on request.
_HANDLER = """\
import json
import os

import boto3

_queue = boto3.client("sqs")


def handler(event, context):
    source = event["triggerSource"]
    if source.startswith("CustomEmailSender_"):
        _queue.send_message(QueueUrl=os.environ["SINK_URL"], MessageBody=json.dumps(
            {"source": source, "user": event["userName"], "code": event["request"]["code"]}))
        return event
    meta = event["request"].get("clientMetadata") or {}
    if source == "PostConfirmation_ConfirmForgotPassword" and meta.get("answer") == "garbled":
        return "this is not a trigger event"
    return event
"""

# Encryption SDK suites: id -> (message format version, HKDF hash).
_SUITE_HASH = {0x0378: (1, hashes.SHA384), 0x0478: (2, hashes.SHA512), 0x0578: (2, hashes.SHA512)}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete ``name`` until three reads in a row find it gone; a late log flush can recreate it."""
    stop = time.monotonic() + _LOG_REAP_WAIT_S
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {name} kept reappearing for {_LOG_REAP_WAIT_S:.0f}s")
            time.sleep(2.0)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises AssertionError when it succeeds."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _with_role_retry(call, codes: tuple[str, ...]):
    """``call()``, retried with backoff while a new role, grant or invoke permission propagates."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _open_code(kms, blob: str) -> str:
    """Decrypt an Encryption SDK message: KMS unwraps the data key, AES-GCM opens each frame."""
    raw = base64.b64decode(blob)
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        chunk = raw[pos:pos + n]
        assert len(chunk) == n, f"the encrypted code ends early at byte {pos}"
        pos += n
        return chunk

    def num(fmt: str) -> int:
        return struct.unpack(fmt, take(struct.calcsize(fmt)))[0]

    def sized() -> bytes:
        return take(num(">H"))

    version = num(">B")
    if version == 1:
        assert num(">B") == 0x80, "the encrypted code is not customer-authenticated encrypted data"
    suite = num(">H")
    assert _SUITE_HASH.get(suite, (0,))[0] == version, f"unsupported message version {version} suite {suite:#06x}"
    message_id = take(16 if version == 1 else 32)
    context: dict[str, str] = {}
    aad = sized()
    if aad:
        count, off = struct.unpack_from(">H", aad)[0], 2
        for _ in range(count):
            pair = []
            for _side in range(2):
                size = struct.unpack_from(">H", aad, off)[0]
                pair.append(aad[off + 2:off + 2 + size].decode())
                off += 2 + size
            context[pair[0]] = pair[1]
    kms_keys = []
    for _ in range(num(">H")):
        provider, _info, wrapped = sized(), sized(), sized()
        if provider == b"aws-kms":
            kms_keys.append(wrapped)
    framed = num(">B") == 2
    if version == 1:
        take(4)  # reserved
        assert num(">B") == 12, "the header IV is not 12 bytes"
        frame_size = num(">I")
        take(12 + 16)  # the header's IV and authentication tag
    else:
        frame_size = num(">I")
        take(32 + 16)  # commitment key, then the header's authentication tag
    assert framed and kms_keys, "the encrypted code is not a framed message under a KMS data key"
    plain_key = kms.decrypt(CiphertextBlob=kms_keys[0], EncryptionContext=context)["Plaintext"]
    if version == 1:
        hkdf = HKDF(algorithm=_SUITE_HASH[suite][1](), length=32, salt=None,
                    info=struct.pack(">H", suite) + message_id)
    else:
        hkdf = HKDF(algorithm=_SUITE_HASH[suite][1](), length=32, salt=message_id,
                    info=struct.pack(">H", suite) + b"DERIVEKEY")
    key = hkdf.derive(plain_key)
    gcm = AESGCM(key)
    text = b""
    while True:
        seq = num(">I")
        last = seq == 0xFFFFFFFF
        if last:
            seq = num(">I")
        iv = take(12)
        body = take(num(">I") if last else frame_size)
        label = b"AWSKMSEncryptionClient Final Frame" if last else b"AWSKMSEncryptionClient Frame"
        text += gcm.decrypt(iv, body + take(16), message_id + label + struct.pack(">IQ", seq, len(body)))
        if last:
            return text.decode()


def _next_code(sqs, queue_url: str, source: str, seen: set) -> str:
    """The encrypted code of the next queued ``source`` mail not in ``seen``; a redelivery is skipped."""
    stop = time.monotonic() + _CODE_WAIT_S
    while time.monotonic() < stop:
        for msg in sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                       WaitTimeSeconds=10).get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            mail = json.loads(msg["Body"])
            if mail["source"] == source and mail["code"] not in seen:
                seen.add(mail["code"])
                return mail["code"]
    raise AssertionError(f"no {source} mail reached the queue in {_CODE_WAIT_S:.0f}s")


def _delete_pool(idp, pool_id: str) -> None:
    """Delete the pool and wait until it reads absent, so its key outlives it."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + _POOL_GONE_WAIT_S
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"the user pool still reads present {_POOL_GONE_WAIT_S:.0f}s after its delete")
        time.sleep(2.0)


def _signs_in(idp, pool_id: str, client_id: str, user: str, password: str) -> str:
    try:
        idp.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                                AuthParameters={"USERNAME": user, "PASSWORD": password})
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "signed-in"


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ConfirmForgotPassword is refused with InvalidLambdaResponseException when the post-confirmation
    trigger answers with something other than its event, though the new password already applies;
    a reset whose trigger answers with its event is accepted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-post-confirmation.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-email-sender.html
    """
    idp, kms, sqs = ctx.client("cognito-idp"), ctx.client("kms"), ctx.client("sqs")
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    region = re.escape(ctx.region)

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-behav-cfp-key-"), KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))
    assert re.fullmatch(rf"arn:aws:kms:{region}:{ctx.account}:key/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}",
                        key_arn), "CreateKey answered a key ARN not shaped arn:aws:kms:<region>:<account>:key/<uuid>"

    queue = ctx.unique_name("sim2real-behav-cfp-")
    queue_url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=queue_url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(queue)}", queue_url), (
        f"CreateQueue answered a queue URL not ending /<account>/{queue}"
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert queue_arn == f"arn:aws:sqs:{ctx.region}:{ctx.account}:{queue}", f"the queue reads ARN {queue_arn!r}"

    role = ctx.unique_name("sim2real-behav-cfp-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"CreateRole answered ARN {role_arn!r}"
    fn = ctx.unique_name("sim2real-behav-cfp-")[:64]
    iam.put_role_policy(RoleName=role, PolicyName="queue-and-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}:*"},
        ]}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="queue-and-logs"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda n=f"/aws/lambda/{fn}": _reap_log_group(logs, n))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("trigger.py", _HANDLER)
    fn_arn = _with_role_retry(lambda: lam.create_function(
        FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="trigger.handler",
        Code={"ZipFile": archive.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
        Environment={"Variables": {"SINK_URL": queue_url}},
    )["FunctionArn"], ("InvalidParameterValueException",))
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f), "ResourceNotFoundException"))
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}", (
        f"CreateFunction answered ARN {fn_arn!r}"
    )
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cfp-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "PostConfirmation": fn_arn, "KMSKeyID": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda p=pool_id: _delete_pool(idp, p))
    assert re.fullmatch(rf"{region}_[A-Za-z0-9]+", pool_id), f"CreateUserPool answered pool id {pool_id!r}"
    assert pool["Arn"] == f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}", (
        f"CreateUserPool answered pool ARN {pool['Arn']!r}"
    )
    lam.add_permission(FunctionName=fn, StatementId="cognito-triggers", Action="lambda:InvokeFunction",
                       Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"])
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="reset-client", ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{1,128}", client_id), f"CreateUserPoolClient answered client id {client_id!r}"

    user = ctx.unique_name("sim2real-cfp-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
                          UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                                          {"Name": "email_verified", "Value": "true"}])
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_OLD_PASSWORD, Permanent=True)

    sent = _with_role_retry(lambda: idp.forgot_password(ClientId=client_id, Username=user),
                            ("UserLambdaValidationException", "InvalidLambdaResponseException", "KMSException"))
    medium = sent["CodeDeliveryDetails"]["DeliveryMedium"]
    assert medium == "EMAIL", f"ForgotPassword reported delivery medium {medium!r}"
    mails: set = set()
    code = _open_code(kms, _next_code(sqs, queue_url, "CustomEmailSender_ForgotPassword", mails))
    assert re.fullmatch(r"\d{6}", code), f"the reset code is not six digits ({len(code)} chars)"

    refused = _refusal(lambda: idp.confirm_forgot_password(
        ClientId=client_id, Username=user, ConfirmationCode=code, Password=_NEW_PASSWORD,
        ClientMetadata={"answer": "garbled"}))
    assert refused == _BAD_OUTPUT, f"ConfirmForgotPassword under a malformed trigger answer gave {refused!r}"

    # The trigger runs after the reset, so the refused call has already replaced the password.
    old_state = _signs_in(idp, pool_id, client_id, user, _OLD_PASSWORD)
    new_state = _signs_in(idp, pool_id, client_id, user, _NEW_PASSWORD)
    assert (old_state, new_state) == ("NotAuthorizedException", "signed-in"), (
        f"after the refused reset the old password reads {old_state!r} and the new one {new_state!r}"
    )

    # A second reset whose trigger answers with its event is accepted.
    idp.forgot_password(ClientId=client_id, Username=user)
    second = _open_code(kms, _next_code(sqs, queue_url, "CustomEmailSender_ForgotPassword", mails))
    assert re.fullmatch(r"\d{6}", second), f"the second reset code is not six digits ({len(second)} chars)"
    idp.confirm_forgot_password(ClientId=client_id, Username=user, ConfirmationCode=second,
                                Password=_THIRD_PASSWORD, ClientMetadata={"answer": "event"})
    replaced = _signs_in(idp, pool_id, client_id, user, _NEW_PASSWORD)
    third = _signs_in(idp, pool_id, client_id, user, _THIRD_PASSWORD)
    assert (replaced, third) == ("NotAuthorizedException", "signed-in"), (
        f"after the accepted reset the replaced password reads {replaced!r} and the third one {third!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
