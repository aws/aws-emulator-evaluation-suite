"""confirm-forgot-password-expired-until-a-reset-code-is-requested."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "confirm-forgot-password-expired-until-a-reset-code-is-requested"
GROUP = "triggers"
SERVICES = ["cognito-idp", "kms", "lambda", "sqs"]

# One function serves both triggers: it confirms and email-verifies at sign-up, and hands the
# still-encrypted code of every custom email sender event to the queue the check reads.
_RELAY_SOURCE = '''
import json
import os

import boto3

_queue = boto3.client("sqs")


def handler(event, context):
    source = event["triggerSource"]
    if source.startswith("PreSignUp_"):
        event["response"]["autoConfirmUser"] = True
        event["response"]["autoVerifyEmail"] = True
        return event
    _queue.send_message(
        QueueUrl=os.environ["CODE_QUEUE_URL"],
        MessageBody=json.dumps({"source": source, "user": event["userName"],
                                "code": event["request"]["code"]}),
    )
    return event
'''

_ORIGINAL = "Harbor-Lights-2041"
_PROPOSED = "Copper-Kettle-7718"
_GUESS = "482913"
_NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
_WRONG_CODE = ("CodeMismatchException", "Invalid verification code provided, please try again.")
_BAD_LOGIN = ("NotAuthorizedException", "Incorrect username or password.")

# HKDF hash by the high byte of an Encryption SDK algorithm suite id; 0x00 suites use the key as is.
_SUITE_HASH = {0x00: None, 0x01: hashes.SHA256, 0x02: hashes.SHA256, 0x03: hashes.SHA384,
               0x04: hashes.SHA512, 0x05: hashes.SHA512}
_SUITE_KEY_BYTES = {0x14: 16, 0x46: 24, 0x78: 32}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _open_code(kms, blob: bytes) -> str:
    """Plaintext of a framed Encryption SDK message whose data key the KMS key wraps."""
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        chunk = blob[pos:pos + n]
        if len(chunk) != n:
            raise AssertionError("the encrypted code ends inside its message format")
        pos += n
        return chunk

    def u16() -> int:
        return struct.unpack(">H", take(2))[0]

    version = take(1)[0]
    if version not in (1, 2):
        raise AssertionError(f"the encrypted code has message format version {version}")
    if version == 1:
        take(1)
    suite = u16()
    message_id = take(16 if version == 1 else 32)
    context: dict[str, str] = {}
    if u16():
        for _ in range(u16()):
            name = take(u16()).decode()
            context[name] = take(u16()).decode()
    wrapped = []
    for _ in range(u16()):
        take(u16())
        take(u16())
        wrapped.append(take(u16()))
    take(1)
    iv_len = 0
    if version == 1:
        take(4)
        iv_len = take(1)[0]
    frame_len = struct.unpack(">I", take(4))[0]
    commitment = take(32) if version == 2 else b""
    take(16 if version == 2 else iv_len + 16)

    data_key = kms.decrypt(CiphertextBlob=wrapped[0], EncryptionContext=context)["Plaintext"]
    digest = _SUITE_HASH[suite >> 8]
    if digest is None:
        key = data_key
    elif version == 2:
        def derive(info: bytes) -> bytes:
            return HKDF(algorithm=digest(), length=32, salt=message_id, info=info).derive(data_key)
        key = derive(struct.pack(">H", suite) + b"DERIVEKEY")
        if derive(b"COMMITKEY") != commitment:
            raise AssertionError("the encrypted code's key commitment does not match its data key")
    else:
        key = HKDF(algorithm=digest(), length=_SUITE_KEY_BYTES[suite & 0xFF], salt=None,
                   info=struct.pack(">H", suite) + message_id).derive(data_key)

    gcm = AESGCM(key)
    plain = b""
    while True:
        seq = struct.unpack(">I", take(4))[0]
        final = seq == 0xFFFFFFFF
        if final:
            seq = struct.unpack(">I", take(4))[0]
        iv = take(12)
        length = struct.unpack(">I", take(4))[0] if final else frame_len
        label = b"AWSKMSEncryptionClient Final Frame" if final else b"AWSKMSEncryptionClient Frame"
        plain += gcm.decrypt(iv, take(length + 16), message_id + label + struct.pack(">IQ", seq, length))
        if final:
            return plain.decode()


def _await_relay(ctx, sqs, queue_url: str, *, budget_s: float = 90.0) -> dict:
    """The first relayed custom email sender event, polled within a bounded budget."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(budget_s, max(left - 60, 10))
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=1, WaitTimeSeconds=10)
        for message in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            return json.loads(message["Body"])
    raise AssertionError(f"no custom email sender event reached the queue within {budget_s}s")


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", source)
    return buf.getvalue()


def _code_key(ctx, kms) -> str:
    """A symmetric key the account administers and Cognito may encrypt codes under."""
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolsEncrypt", "Effect": "Allow",
             "Principal": {"Service": "cognito-idp.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:CreateGrant"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    arn = kms.create_key(Description="password reset code wrapping key",
                         Policy=json.dumps(policy),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _retire_key(kms, arn), "NotFoundException"))
    return arn


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion; an invalid state passes only for a key already pending it."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _relay_role(ctx, iam, name: str, queue_arn: str) -> str:
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    send = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
    }
    basic = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=basic)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=basic),
                             "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="relay-codes", PolicyDocument=json.dumps(send))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="relay-codes"),
                             "NoSuchEntity"))
    return arn


def _relay_function(ctx, lam, name: str, role_arn: str, queue_url: str) -> str:
    """Create the trigger, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": _bundle(_RELAY_SOURCE)}, Timeout=10,
                Environment={"Variables": {"CODE_QUEUE_URL": queue_url}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


def _sign_in(idp, client_id: str, username: str, password: str):
    return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                             AuthParameters={"USERNAME": username, "PASSWORD": password})


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """ConfirmForgotPassword before ForgotPassword requested a code is refused with
    ExpiredCodeException and keeps the password; once a code is requested, a wrong code gives
    CodeMismatchException and the code the custom email sender received resets the password.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ConfirmForgotPassword.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-email-sender.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-relay-")

    key_arn = _code_key(ctx, kms)
    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-codes-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role_arn = _relay_role(ctx, iam, ctx.unique_name("sim2real-xsvc-relay-role-"), queue_arn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    fn_arn = _relay_function(ctx, lam, fn_name, role_arn, queue_url)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-reset-pool-"),
        LambdaConfig={"PreSignUp": fn_arn, "KMSKeyID": key_arn,
                      "CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn}},
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-triggers",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="reset-client", PreventUserExistenceErrors="ENABLED",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-reset-")
    out = idp.sign_up(ClientId=client_id, Username=username, Password=_ORIGINAL,
                      UserAttributes=[{"Name": "email", "Value": "jane.doe@example.com"}])
    assert out["UserConfirmed"] is True, (
        f"the trigger auto-confirms, but SignUp reported UserConfirmed={out['UserConfirmed']!r}"
    )

    # No code requested yet: the guess is answered as an expired code.
    got = _refusal(lambda: idp.confirm_forgot_password(
        ClientId=client_id, Username=username, ConfirmationCode=_GUESS, Password=_PROPOSED))
    assert got == _NO_CODE, f"ConfirmForgotPassword with no code ever requested gave {got!r}"
    ghost = ctx.unique_name("sim2real-ghost-")
    got = _refusal(lambda: idp.confirm_forgot_password(
        ClientId=client_id, Username=ghost, ConfirmationCode=_GUESS, Password=_PROPOSED))
    assert got == _NO_CODE, f"ConfirmForgotPassword for a username never created gave {got!r}"
    got = _refusal(lambda: _sign_in(idp, client_id, username, _PROPOSED))
    assert got == _BAD_LOGIN, f"the refused reset's password signed in, or failed as {got!r}"

    delivery = idp.forgot_password(ClientId=client_id, Username=username)["CodeDeliveryDetails"]
    assert (delivery["DeliveryMedium"], delivery["AttributeName"]) == ("EMAIL", "email"), (
        f"ForgotPassword for an email-verified user delivered as {delivery!r}"
    )
    relayed = _await_relay(ctx, sqs, queue_url)
    assert (relayed["source"], relayed["user"]) == ("CustomEmailSender_ForgotPassword", username), (
        f"the custom email sender received source {relayed['source']!r}; "
        f"user matches the one who asked: {relayed['user'] == username}"
    )
    code = _open_code(kms, base64.b64decode(relayed["code"]))

    # A code now exists: a wrong one is a mismatch, no longer an expired code.
    wrong = str((int(code) + 1) % 10 ** len(code)).zfill(len(code))
    got = _refusal(lambda: idp.confirm_forgot_password(
        ClientId=client_id, Username=username, ConfirmationCode=wrong, Password=_PROPOSED))
    assert got == _WRONG_CODE, f"ConfirmForgotPassword with a wrong code after a request gave {got!r}"

    idp.confirm_forgot_password(ClientId=client_id, Username=username, ConfirmationCode=code,
                                Password=_PROPOSED)
    got = _refusal(lambda: _sign_in(idp, client_id, username, _ORIGINAL))
    assert got == _BAD_LOGIN, f"the replaced password still signed in, or failed as {got!r}"
    tokens = _sign_in(idp, client_id, username, _PROPOSED)["AuthenticationResult"]
    assert tokens["TokenType"] == "Bearer", f"the reset password returned {sorted(tokens)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
