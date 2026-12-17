"""confirm-sign-up-session-signs-the-user-in-once."""
from __future__ import annotations

import base64
import io
import json
import re
import struct
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from behavioral_harness import tags

CHECK = "confirm-sign-up-session-signs-the-user-in-once"
GROUP = "sign-up-auto-sign-in"
SERVICES = ["cognito-idp"]

_PASSWORD = "Quill-Ember-58!"

# The sender trigger only writes the encrypted code to its own log, where the caller reads it.
_HANDLER = """
import json


def handler(event, context):
    request = event.get("request") or {}
    print(json.dumps({"relay": event.get("triggerSource"), "user": event.get("userName"),
                      "code": request.get("code")}))
    return None
"""

_FRAME_AAD = b"AWSKMSEncryptionClient Frame"
_FINAL_AAD = b"AWSKMSEncryptionClient Final Frame"
_SINGLE_AAD = b"AWSKMSEncryptionClient Single Block"


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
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
                    budget_s: float = 120.0) -> None:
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


class _Reader:
    """Sequential reader over an Encryption SDK message."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        chunk = self.data[self.pos:self.pos + n]
        assert len(chunk) == n, f"message ended {n - len(chunk)} byte(s) early at {self.pos}"
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]


def _decrypt_code(kms, blob_b64: str) -> str:
    """Decrypt an Encryption SDK message whose data key the check's own KMS key wraps."""
    r = _Reader(base64.b64decode(blob_b64))
    version = r.u8()
    assert version in (1, 2), f"unknown message format version {version}"
    if version == 1:
        assert r.u8() == 0x80, "version 1 message without the customer-authenticated type"
    suite = r.u16()
    message_id = r.take(16 if version == 1 else 32)
    context: dict[str, str] = {}
    aad_len = r.u16()
    if aad_len:
        for _ in range(r.u16()):
            key = r.take(r.u16()).decode()
            context[key] = r.take(r.u16()).decode()
    keys = []
    for _ in range(r.u16()):
        provider = r.take(r.u16()).decode()
        info = r.take(r.u16()).decode()
        keys.append((provider, info, r.take(r.u16())))
    content_type = r.u8()
    if version == 1:
        r.take(4)
        iv_len = r.u8()
        frame_len = r.u32()
        r.take(iv_len + 16)
    else:
        frame_len = r.u32()
        commitment = r.take(32)
        r.take(16)
    wrapped = [k for k in keys if k[0] == "aws-kms"]
    assert wrapped, f"no aws-kms data key among providers {[k[0] for k in keys]!r}"
    data_key = kms.decrypt(
        CiphertextBlob=wrapped[0][2], KeyId=wrapped[0][1], EncryptionContext=context
    )["Plaintext"]
    suite_id = struct.pack(">H", suite)
    if version == 2:
        def derive(info: bytes) -> bytes:
            return HKDF(algorithm=hashes.SHA512(), length=32, salt=message_id, info=info).derive(data_key)
        assert derive(b"COMMITKEY") == commitment, "the message's key commitment does not verify"
        key = derive(suite_id + b"DERIVEKEY")
    elif suite == 0x0078:
        key = data_key
    else:
        algo = hashes.SHA384() if suite == 0x0378 else hashes.SHA256()
        key = HKDF(algorithm=algo, length=32, salt=None, info=suite_id + message_id).derive(data_key)
    gcm = AESGCM(key)
    plain = b""
    if content_type == 1:
        iv = r.take(12)
        length = struct.unpack(">Q", r.take(8))[0]
        body = r.take(length + 16)
        aad = message_id + _SINGLE_AAD + struct.pack(">IQ", 1, length)
        return gcm.decrypt(iv, body, aad).decode()
    while True:
        seq = r.u32()
        final = seq == 0xFFFFFFFF
        if final:
            seq = r.u32()
        iv = r.take(12)
        length = r.u32() if final else frame_len
        body = r.take(length + 16)
        aad = message_id + (_FINAL_AAD if final else _FRAME_AAD) + struct.pack(">IQ", seq, length)
        plain += gcm.decrypt(iv, body, aad)
        if final:
            return plain.decode()


def _await_code(logs, group: str, user: str, *, budget_s: float = 90.0) -> str:
    """The encrypted sign-up code the sender trigger logged for ``user``."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            events = logs.filter_log_events(logGroupName=group, filterPattern='"relay"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        for event in events:
            text = event["message"].strip()
            if not text.startswith("{"):
                continue
            entry = json.loads(text)
            if entry.get("user") == user and entry.get("relay") == "CustomEmailSender_SignUp":
                return entry["code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no sign-up code reached the sender trigger for {user!r} in {budget_s}s")
        time.sleep(2)


def _create_function(lam, name: str, role_arn: str) -> str:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _HANDLER)
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=20, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError("unreachable")


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _drop_pool(idp, pool_id: str) -> None:
    idp.delete_user_pool(UserPoolId=pool_id)
    deadline = time.monotonic() + 60
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"user pool {pool_id} still described 60s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """The Session ConfirmSignUp returns signs the confirmed user in through USER_AUTH with no
    password, exactly once; replaying it or naming another user with it is refused.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ConfirmSignUp.html
    """
    idp = ctx.client("cognito-idp")
    # SignUp and ConfirmSignUp are sent once: a resent SignUp meets the user its first try made.
    idp_once = ctx.client("cognito-idp", config=Config(retries={"total_max_attempts": 1}))
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}", KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda arn=key_arn: kms.schedule_key_deletion(KeyId=arn, PendingWindowInDays=7))
    partition = key_arn.split(":")[1]

    fn_name = ctx.unique_name("sim2real-behav-csas-")
    group = f"/aws/lambda/{fn_name}"
    role = ctx.unique_name("sim2real-behav-csas-role-")
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    group_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    iam.put_role_policy(
        RoleName=role, PolicyName="write-own-log",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": group_arn},
                {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": f"{group_arn}:*"},
            ],
        }),
    )
    role_arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda n=fn_name: lam.delete_function(FunctionName=n),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-csas-pool-"),
        AutoVerifiedAttributes=["email"],
        LambdaConfig={
            "CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
            "KMSKeyID": key_arn,
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: _drop_pool(idp, p), "ResourceNotFoundException"))
    assert re.fullmatch(r"[\w-]+_[0-9a-zA-Z]+", pool_id), f"user pool id {pool_id!r} is malformed"
    lam.add_permission(
        FunctionName=fn_name, StatementId="cognito-sender", Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com", SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="csas", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = ctx.unique_name("sim2real-csas-member-")
    other = ctx.unique_name("sim2real-csas-other-")
    sessions = {}
    for user in (member, other):
        signed_up = idp_once.sign_up(
            ClientId=client_id, Username=user, Password=_PASSWORD,
            UserAttributes=[{"Name": "email", "Value": f"success+{user}@simulator.amazonses.com"}],
        )
        assert signed_up.get("UserConfirmed") is False, f"SignUp answered {signed_up!r}"
        assert len(signed_up.get("Session") or "") >= 20, f"SignUp for {user!r} returned no Session"
        sessions[user] = signed_up["Session"]
    codes = {user: _decrypt_code(kms, _await_code(logs, group, user)) for user in (member, other)}
    for user, code in codes.items():
        assert re.fullmatch(r"\d{6}", code), f"the decrypted sign-up code for {user!r} is {code!r}"

    confirmed = {}
    for user in (member, other):
        answer = idp_once.confirm_sign_up(
            ClientId=client_id, Username=user, ConfirmationCode=codes[user], Session=sessions[user],
        )
        assert len(answer.get("Session") or "") >= 20, f"ConfirmSignUp for {user!r} returned {answer!r}"
        confirmed[user] = answer["Session"]
        status = idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserStatus"]
        assert status == "CONFIRMED", f"after ConfirmSignUp {user!r} is {status!r}"

    crossed = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member},
        Session=confirmed[other],
    ))
    assert crossed == ("NotAuthorizedException", "Invalid code or auth state for the user."), (
        f"another user's confirmation session answered {crossed!r}"
    )

    started = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member},
        Session=confirmed[member],
    )
    result = started.get("AuthenticationResult") or {}
    assert "AccessToken" in result and "ChallengeName" not in started, (
        f"the confirmation session did not sign the user in: {sorted(started)!r}"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    attrs = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert me["Username"] == member, f"the issued access token names {me['Username']!r}"
    assert attrs.get("email_verified") == "true", f"the confirmed email reads {attrs!r}"

    replayed = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": member},
        Session=confirmed[member],
    ))
    assert replayed == (
        "NotAuthorizedException", "Invalid session for the user, session can only be used once."
    ), (
        f"replaying a spent confirmation session answered {replayed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
