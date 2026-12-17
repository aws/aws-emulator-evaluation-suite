"""confirm-forgot-password-to-a-remembered-password-refused."""
from __future__ import annotations

import base64
import io
import json
import re
import secrets
import struct
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "confirm-forgot-password-to-a-remembered-password-refused"
GROUP = "password-recovery"
SERVICES = ["cognito-idp"]

_POOL_ID = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[0-9A-Za-z]+$")
_CLIENT_ID = re.compile(r"^[a-z0-9]{20,32}$")
_KEY_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$")
_RESET_SOURCE = "CustomEmailSender_ForgotPassword"

_SENDER_SRC = """\
import json
import os

import boto3

_sqs = boto3.client("sqs")


def handler(event, context):
    _sqs.send_message(
        QueueUrl=os.environ["CODE_SINK"],
        MessageBody=json.dumps({
            "source": event["triggerSource"],
            "user": event["userName"],
            "code": event["request"].get("code"),
        }),
    )
"""

# Encryption SDK algorithm suites: id -> (message format version, HKDF hash).
_SUITES = {
    0x0178: (1, hashes.SHA256),
    0x0378: (1, hashes.SHA384),
    0x0478: (2, hashes.SHA512),
    0x0578: (2, hashes.SHA512),
}


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        assert len(chunk) == n, f"encrypted code ended early at byte {self.pos} (wanted {n})"
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def field(self) -> bytes:
        return self.take(self.u16())


def _decrypt_code(kms, blob_b64: str) -> str:
    """Opens an Encryption SDK message: KMS unwraps its data key, AES-GCM opens its frames."""
    r = _Reader(base64.b64decode(blob_b64))
    version = r.u8()
    if version == 1:
        assert r.u8() == 0x80, "message type is not customer-authenticated encrypted data"
    suite = r.u16()
    assert suite in _SUITES and _SUITES[suite][0] == version, (
        f"unexpected algorithm suite {suite:#06x} for message version {version}"
    )
    message_id = r.take(16 if version == 1 else 32)
    context = {}
    aad = _Reader(r.field())
    if aad.data:
        for _ in range(aad.u16()):
            name = aad.field().decode()
            context[name] = aad.field().decode()
    wrapped = []
    for _ in range(r.u16()):
        provider, _info, ciphertext = r.field(), r.field(), r.field()
        if provider == b"aws-kms":
            wrapped.append(ciphertext)
    content_type = r.u8()
    if version == 1:
        r.take(4)
        assert r.u8() == 12, "header IV length is not 12"
        frame_len = r.u32()
        r.take(12 + 16)
    else:
        frame_len = r.u32()
        r.take(32 + 16)
    assert wrapped, "the encrypted code carries no aws-kms data key"
    data_key = kms.decrypt(CiphertextBlob=wrapped[0], EncryptionContext=context)["Plaintext"]
    if version == 1:
        hkdf = HKDF(algorithm=_SUITES[suite][1](), length=32, salt=None,
                    info=struct.pack(">H", suite) + message_id)
    else:
        hkdf = HKDF(algorithm=_SUITES[suite][1](), length=32, salt=message_id,
                    info=struct.pack(">H", suite) + b"DERIVEKEY")
    gcm = AESGCM(hkdf.derive(data_key))

    def open_block(label: bytes, seq: int, iv: bytes, body: bytes, tag: bytes) -> bytes:
        block_aad = message_id + label + struct.pack(">IQ", seq, len(body))
        return gcm.decrypt(iv, body + tag, block_aad)

    out = b""
    if content_type == 1:
        iv = r.take(12)
        body = r.take(r.u64())
        out = open_block(b"AWSKMSEncryptionClient Single Block", 1, iv, body, r.take(16))
    else:
        while True:
            seq = r.u32()
            if seq == 0xFFFFFFFF:
                seq, iv = r.u32(), r.take(12)
                body = r.take(r.u32())
                out += open_block(b"AWSKMSEncryptionClient Final Frame", seq, iv, body, r.take(16))
                break
            iv = r.take(12)
            out += open_block(b"AWSKMSEncryptionClient Frame", seq, iv, r.take(frame_len),
                              r.take(16))
    return out.decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 40.0) -> None:
    """Deletes log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _create_function(lam, **kwargs) -> str:
    """CreateFunction, retried while the fresh execution role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)["FunctionArn"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assume" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the execution role never became assumable by Lambda")


def _next_code(sqs, queue_url: str, username: str, budget_s: float = 60.0) -> str:
    """The ciphertext of the next reset code the sender trigger forwarded for ``username``."""
    deadline = time.monotonic() + budget_s
    seen = []
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            body = json.loads(msg["Body"])
            seen.append(body["source"])
            if body["source"] == _RESET_SOURCE and body["user"] == username and body["code"]:
                return body["code"]
    raise AssertionError(f"no {_RESET_SOURCE} delivery for the user within {budget_s}s; saw {seen!r}")


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """With password history on, ConfirmForgotPassword carrying a valid reset code and a remembered
    password is refused (PasswordHistoryPolicyViolationException, exact message) and leaves the
    password as it was; the same code then sets a password the user never had."""
    idp, kms, sqs = ctx.client("cognito-idp"), ctx.client("kms"), ctx.client("sqs")
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")

    key_arn = kms.create_key(
        Description="sim2real-behav reset-code key",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": "pwhistory-reset"}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
                             "NotFoundException"))
    assert _KEY_ARN.fullmatch(key_arn), f"KMS key ARN has an unexpected form: {key_arn!r}"

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-behav-resetsink-"),
                                 tags={"sim2real": "pwhistory-reset"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    fn_name = ctx.unique_name("sim2real-behav-resetsend-")
    role = fn_name
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "pwhistory-reset"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    log_group = f"/aws/lambda/{fn_name}"
    iam.put_role_policy(RoleName=role, PolicyName="forward-codes", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn},
        ]}))

    # The role grants no CloudWatch Logs access, so no log group can outlive the function;
    # the reap still removes one should the runtime create it.
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("sender.py", _SENDER_SRC)
    fn_arn = _create_function(
        lam, FunctionName=fn_name, Runtime="python3.13", Role=role_arn, Handler="sender.handler",
        Code={"ZipFile": buf.getvalue()}, Timeout=15,
        Environment={"Variables": {"CODE_SINK": queue_url}},
        Tags={"sim2real": "pwhistory-reset"},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pwhistory-"),
        UserPoolTier="ESSENTIALS",
        Policies={"PasswordPolicy": {
            "MinimumLength": 10, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": False, "PasswordHistorySize": 2}},
        AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
        UserPoolTags={"sim2real": "pwhistory-reset"},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert _POOL_ID.fullmatch(pool_id), f"user pool id has an unexpected form: {pool_id!r}"
    stored = pool["Policies"]["PasswordPolicy"].get("PasswordHistorySize")
    assert stored == 2, f"the pool stored PasswordHistorySize {stored!r}, expected 2"
    lam.add_permission(FunctionName=fn_name, StatementId="cognito-sender",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"])

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="pwhistory-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert _CLIENT_ID.fullmatch(client_id), f"app client id has an unexpected form: {client_id!r}"

    def strong() -> str:
        return "Rk" + secrets.token_hex(6) + "9q"

    older, current, fresh = strong(), strong(), strong()
    username = "pwhistory-member"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"},
                        {"Name": "email_verified", "Value": "true"}],
    )
    for pw in (older, current):
        idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=pw,
                                    Permanent=True)

    def signs_in(pw: str) -> str:
        try:
            idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                              AuthParameters={"USERNAME": username, "PASSWORD": pw})
        except ClientError as exc:
            return exc.response["Error"]["Code"]
        return "signed-in"

    for attempt in range(10):
        try:
            sent = idp.forgot_password(ClientId=client_id, Username=username)
            break
        except ClientError as exc:
            # The trigger's invoke permission and the key grant can lag their creation.
            if exc.response["Error"]["Code"] not in ("UserLambdaValidationException",
                                                     "InvalidLambdaResponseException",
                                                     "KMSException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    medium = sent["CodeDeliveryDetails"]["DeliveryMedium"]
    assert medium == "EMAIL", f"ForgotPassword reported delivery medium {medium!r}"
    code = _decrypt_code(kms, _next_code(sqs, queue_url, username))
    assert re.fullmatch(r"\d{6}", code), f"the decrypted reset code is not six digits ({len(code)})"

    def confirm(pw: str) -> dict:
        return idp.confirm_forgot_password(ClientId=client_id, Username=username,
                                           ConfirmationCode=code, Password=pw)

    got = _refusal(lambda: confirm(older))
    want = ("PasswordHistoryPolicyViolationException",
            "Password has previously been used")
    assert got == want, f"reset to a remembered password returned {got!r}, want {want!r}"

    assert signs_in(current) == "signed-in", "the refused reset changed the current password"
    assert signs_in(older) == "NotAuthorizedException", "the refused reset set the remembered password"

    confirm(fresh)
    assert signs_in(fresh) == "signed-in", "the reset to a new password did not take effect"
    assert signs_in(current) == "NotAuthorizedException", "the replaced password still signs in"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
