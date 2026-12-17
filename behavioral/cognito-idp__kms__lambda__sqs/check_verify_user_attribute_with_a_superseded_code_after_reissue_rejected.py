"""verify-user-attribute-with-a-superseded-code-after-reissue-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "verify-user-attribute-with-a-superseded-code-after-reissue-rejected"
GROUP = "custom-email-sender"
SERVICES = ["cognito-idp", "kms", "lambda", "sqs"]

_SOURCE = "CustomEmailSender_VerifyUserAttribute"

_HANDLER = '''
import json
import os
import time

import boto3
from botocore.exceptions import ClientError

_sqs = boto3.client("sqs")


def handler(event, context):
    note = {
        "source": event["triggerSource"],
        "email": event["request"].get("userAttributes", {}).get("email"),
        "code": event["request"].get("code"),
    }
    # The execution role is new; its sqs:SendMessage grant may still be propagating.
    for attempt in range(8):
        try:
            _sqs.send_message(QueueUrl=os.environ["NOTE_QUEUE"], MessageBody=json.dumps(note))
            return
        except ClientError as exc:
            if "AccessDenied" not in exc.response["Error"]["Code"] or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
'''

# Encryption SDK algorithm suites: id -> (data key bytes, HKDF hash or None).
_SUITES = {
    0x0014: (16, None), 0x0046: (24, None), 0x0078: (32, None),
    0x0114: (16, hashes.SHA256), 0x0146: (24, hashes.SHA256), 0x0178: (32, hashes.SHA256),
    0x0214: (16, hashes.SHA256), 0x0346: (24, hashes.SHA384), 0x0378: (32, hashes.SHA384),
    0x0478: (32, hashes.SHA512), 0x0578: (32, hashes.SHA512),
}


class _Bytes:
    """A big-endian cursor over an Encryption SDK message."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        assert len(chunk) == n, f"message ended at byte {self.pos}, wanted {n} more"
        self.pos += n
        return chunk

    def num(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")


def _open_code(kms, wrapped: str) -> str:
    """Decrypt the Encryption SDK message Cognito wraps a code in, unwrapping its key through KMS."""
    m = _Bytes(base64.b64decode(wrapped))
    version = m.num(1)
    if version == 1:
        assert m.num(1) == 0x80, "version 1 message is not a customer-authenticated message"
    assert version in (1, 2), f"unknown message format version {version}"
    suite = m.num(2)
    assert suite in _SUITES, f"unknown algorithm suite 0x{suite:04x}"
    key_len, digest = _SUITES[suite]
    message_id = m.take(16 if version == 1 else 32)
    context: dict[str, str] = {}
    pairs = _Bytes(m.take(m.num(2)))
    if pairs.data:
        for _ in range(pairs.num(2)):
            name = pairs.take(pairs.num(2)).decode()
            context[name] = pairs.take(pairs.num(2)).decode()
    wrapped_keys = []
    for _ in range(m.num(2)):
        provider = m.take(m.num(2)).decode()
        key_id = m.take(m.num(2)).decode()
        wrapped_keys.append((provider, key_id, m.take(m.num(2))))
    framed = m.num(1)
    assert framed == 2, f"content type {framed} is not the framed type"
    if version == 1:
        m.take(4)
        iv_len = m.num(1)
    else:
        iv_len = 12
    frame_len = m.num(4)
    commitment = m.take(32) if version == 2 else b""
    m.take(iv_len if version == 1 else 0)
    m.take(16)
    kms_keys = [w for w in wrapped_keys if w[0] == "aws-kms"]
    assert kms_keys, f"no aws-kms wrapped key among providers {[w[0] for w in wrapped_keys]!r}"
    data_key = kms.decrypt(
        CiphertextBlob=kms_keys[0][2], KeyId=kms_keys[0][1], EncryptionContext=context
    )["Plaintext"]
    sid = suite.to_bytes(2, "big")
    if version == 2:
        key = HKDF(hashes.SHA512(), 32, message_id, sid + b"DERIVEKEY").derive(data_key)
        commit = HKDF(hashes.SHA512(), 32, message_id, b"COMMITKEY").derive(data_key)
        assert commit == commitment, "the message's key commitment does not match its data key"
    elif digest is None:
        key = data_key
    else:
        key = HKDF(digest(), key_len, None, sid + message_id).derive(data_key)
    plain = b""
    while True:
        seq = m.num(4)
        final = seq == 0xFFFFFFFF
        if final:
            seq = m.num(4)
        iv = m.take(iv_len)
        size = m.num(4) if final else frame_len
        body, tag = m.take(size), m.take(16)
        label = b"AWSKMSEncryptionClient Final Frame" if final else b"AWSKMSEncryptionClient Frame"
        aad = message_id + label + seq.to_bytes(4, "big") + size.to_bytes(8, "big")
        plain += AESGCM(key).decrypt(iv, body + tag, aad)
        if final:
            return plain.decode()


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


def _drop_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _attributes(cog, access: str) -> dict:
    return {a["Name"]: a["Value"] for a in cog.get_user(AccessToken=access)["UserAttributes"]}


def _await_note(sqs, url: str, source: str, budget_s: float = 120.0) -> dict:
    """The first sender note for ``source`` on the queue; raises when none arrives in budget."""
    deadline = time.monotonic() + budget_s
    seen = []
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
            note = json.loads(msg["Body"])
            seen.append(note["source"])
            if note["source"] == source:
                return note
    raise AssertionError(f"no {source} note reached the queue in {budget_s}s; saw {seen!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sender.py", source)
    return buf.getvalue()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:eventing", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second GetUserAttributeVerificationCode hands the custom email sender a new code and
    retires the first: the first is refused and GetUser stays unverified, the second verifies.
    """
    iam, kms, lam = ctx.client("iam"), ctx.client("kms"), ctx.client("lambda")
    sqs, cog = ctx.client("sqs"), ctx.client("cognito-idp")
    label = ctx.unique_name("sim2real-xsvc-")
    tag = {"sim2real": CHECK}

    role = f"{label}-sender"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))

    key_arn = kms.create_key(
        Description=f"{label} sender codes", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException",
    ))

    queue_url = sqs.create_queue(QueueName=f"{label}-notes", tags=tag)["QueueUrl"]
    ctx.on_cleanup(_teardown(
        lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"
    ))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    iam.put_role_policy(
        RoleName=role, PolicyName="send-notes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )

    fn = f"{label}-sender"
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="sender.handler", Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=60,
                Environment={"Variables": {"NOTE_QUEUE": queue_url}}, Tags=tag,
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created role is refused until Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool = cog.create_user_pool(
        PoolName=f"{label}-pool",
        AutoVerifiedAttributes=["email"],
        LambdaConfig={
            "CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
            "KMSKeyID": key_arn,
        },
        UserPoolTags=tag,
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: cog.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    lam.add_permission(
        FunctionName=fn, StatementId="cognito-sender", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=f"{label}-app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user, email = "jane", f"{label}@example.com"
    password = f"Pw1!{label[-16:]}Aa"
    cog.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "false"}],
    )
    cog.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)

    def sign_in() -> dict:
        return cog.initiate_auth(
            ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": password},
        )["AuthenticationResult"]

    access = sign_in()["AccessToken"]
    before = _attributes(cog, access)
    assert (before.get("email"), before.get("email_verified")) == (email, "false"), (
        f"GetUser before verification gave email/email_verified "
        f"{(before.get('email'), before.get('email_verified'))!r}, expected the address and 'false'"
    )

    codes = []
    for request in ("first", "second"):
        delivery = cog.get_user_attribute_verification_code(
            AccessToken=access, AttributeName="email"
        )["CodeDeliveryDetails"]
        assert (delivery["DeliveryMedium"], delivery["AttributeName"]) == ("EMAIL", "email"), (
            f"the {request} request's delivery details were {delivery!r}, expected EMAIL/email"
        )
        note = _await_note(sqs, queue_url, _SOURCE)
        assert note["email"] == email and note["code"], (
            f"the {request} sender event carried email {note['email']!r} and code present "
            f"{bool(note['code'])!r}, expected the user's address and a code"
        )
        codes.append(_open_code(kms, note["code"]))
    first, second = codes
    assert all(re.fullmatch(r"\d{6}", c) for c in codes), f"decrypted codes {codes!r} are not six digits"
    assert first != second, "the reissued code equals the first one; the reissue minted nothing new"

    try:
        refused = cog.verify_user_attribute(AccessToken=access, AttributeName="email", Code=first)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"the superseded first code was accepted: {refused!r}")
    assert got == ("CodeMismatchException", "Invalid verification code provided, please try again."), (
        f"the superseded first code was refused with {got!r}"
    )
    held = _attributes(cog, access)
    assert held.get("email_verified") == "false", (
        f"after the superseded code GetUser reports email_verified {held.get('email_verified')!r}, "
        "expected 'false'"
    )

    cog.verify_user_attribute(AccessToken=access, AttributeName="email", Code=second)
    after = _attributes(cog, access)
    assert (after.get("email"), after.get("email_verified")) == (email, "true"), (
        f"the reissued code left email/email_verified "
        f"{(after.get('email'), after.get('email_verified'))!r}, expected the address and 'true'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
