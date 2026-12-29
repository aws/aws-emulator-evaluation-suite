"""sign-in-policy-email-otp-first-factor-signs-in-until-the-pool-drops-it."""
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

CHECK = "sign-in-policy-email-otp-first-factor-signs-in-until-the-pool-drops-it"
GROUP = "passwordless"
SERVICES = ["cognito-idp"]

_PASSWORD = "Otp-pool!5Wq8nZr"
_OTP_SOURCE = "CustomEmailSender_Authentication"

# The sender writes one JSON line per delivery; the code stays encrypted until the check opens it.
_HANDLER = """\
import json


def handler(event, context):
    req = event.get("request") or {}
    print(json.dumps({"delivery": event.get("triggerSource"), "who": event.get("userName"),
                      "sealed": req.get("code")}))
    return event
"""

# AES-256-GCM algorithm suites: id -> (HKDF digest or None, derives a key commitment).
_GCM_SUITES = {
    0x0078: (None, False),
    0x0178: (hashes.SHA256, False),
    0x0378: (hashes.SHA384, False),
    0x0478: (hashes.SHA512, True),
    0x0578: (hashes.SHA512, True),
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on any failure but the resource's not-found."""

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
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(interval_s)


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 90.0))


class _Reader:
    """Sequential big-endian reads over a sealed message."""

    def __init__(self, raw: bytes):
        self.raw = raw
        self.at = 0

    def bytes(self, n: int) -> bytes:
        end = self.at + n
        if end > len(self.raw):
            raise AssertionError(f"sealed code ends early: need {n} bytes at offset {self.at}")
        chunk = self.raw[self.at:end]
        self.at = end
        return chunk

    def uint(self, width: int) -> int:
        return int.from_bytes(self.bytes(width), "big")

    def sized(self) -> bytes:
        return self.bytes(self.uint(2))


def _unseal(kms, key_arn: str, sealed: str) -> str:
    """Open an Encryption SDK message whose data key ``key_arn`` wraps; returns the plaintext."""
    rd = _Reader(base64.b64decode(sealed))
    version = rd.uint(1)
    assert version in (1, 2), f"sealed code has message format version {version}"
    if version == 1:
        rd.uint(1)  # message type
    suite = rd.uint(2)
    assert suite in _GCM_SUITES, f"sealed code uses algorithm suite {suite:#06x}"
    digest, commits = _GCM_SUITES[suite]
    msg_id = rd.bytes(16 if version == 1 else 32)
    enc_ctx: dict[str, str] = {}
    ctx_rd = _Reader(rd.sized())
    if ctx_rd.raw:
        for _ in range(ctx_rd.uint(2)):
            name = ctx_rd.sized().decode()
            enc_ctx[name] = ctx_rd.sized().decode()
    wrapped = [(rd.sized(), rd.sized(), rd.sized()) for _ in range(rd.uint(2))]
    content_type = rd.uint(1)
    if version == 1:
        rd.bytes(4)
        iv_len = rd.uint(1)
    else:
        iv_len = 12
    frame_len = rd.uint(4)
    commitment = rd.bytes(32) if version == 2 else b""
    header = rd.raw[:rd.at]
    header_iv = rd.bytes(iv_len) if version == 1 else b"\x00" * 12
    header_tag = rd.bytes(16)

    ours = [blob for provider, info, blob in wrapped
            if provider == b"aws-kms" and info.decode() == key_arn]
    assert ours, f"no data key in the sealed code is wrapped by the sender key ({len(wrapped)} keys)"
    plain_key = kms.decrypt(CiphertextBlob=ours[0], KeyId=key_arn,
                            EncryptionContext=enc_ctx)["Plaintext"]
    if digest is None:
        data_key = plain_key
    elif commits:
        data_key = HKDF(digest(), 32, msg_id, suite.to_bytes(2, "big") + b"DERIVEKEY").derive(plain_key)
        expect = HKDF(digest(), 32, msg_id, b"COMMITKEY").derive(plain_key)
        assert expect == commitment, "the sealed code's key commitment does not match its data key"
    else:
        data_key = HKDF(digest(), 32, None, suite.to_bytes(2, "big") + msg_id).derive(plain_key)
    gcm = AESGCM(data_key)
    gcm.decrypt(header_iv, header_tag, header)

    out = b""
    if content_type == 2:
        while True:
            seq = rd.uint(4)
            last = seq == 0xFFFFFFFF
            if last:
                seq = rd.uint(4)
            iv = rd.bytes(iv_len)
            size = rd.uint(4) if last else frame_len
            sealed_body = rd.bytes(size + 16)
            label = b"AWSKMSEncryptionClient Final Frame" if last else b"AWSKMSEncryptionClient Frame"
            out += gcm.decrypt(iv, sealed_body, msg_id + label + struct.pack(">IQ", seq, size))
            if last:
                break
    else:
        iv = rd.bytes(iv_len)
        size = rd.uint(8)
        sealed_body = rd.bytes(size + 16)
        label = b"AWSKMSEncryptionClient Single Block"
        out = gcm.decrypt(iv, sealed_body, msg_id + label + struct.pack(">IQ", 1, size))
    return out.decode()


def _sealed_codes(logs, group: str, user: str, delivery: str, *, budget_s: float) -> list[str]:
    """The sealed codes the sender logged for ``user`` and ``delivery``, polled until one shows."""
    deadline = time.monotonic() + budget_s
    while True:
        seen: list[str] = []
        try:
            for page in logs.get_paginator("filter_log_events").paginate(
                    logGroupName=group, filterPattern=f'"{delivery}"'):
                for event in page["events"]:
                    text = event["message"].strip()
                    if not text.startswith("{"):
                        continue
                    entry = json.loads(text)
                    if entry.get("delivery") == delivery and entry.get("who") == user:
                        seen.append(entry["sealed"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the custom email sender logged no {delivery} for the user "
                                 f"within {budget_s:.0f}s")
        time.sleep(2)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sender.py", source)
    return buf.getvalue()


def _make_sender(lam, name: str, role_arn: str) -> str:
    """Create the sender function, retrying while Lambda cannot yet assume its new role."""
    pause = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="sender.handler",
                Code={"ZipFile": _package(_HANDLER)}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK})["FunctionArn"]
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in text:
                raise
            if attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 10.0)
    raise AssertionError("the sender function was never created")


def _delete_pool(idp, pool_id: str) -> None:
    """Delete the pool and read it back absent, so its key outlives every use of it."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the deleted user pool still describes after 60s")
        time.sleep(2)


def _schedule_key_deletion(kms, key_arn: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        if exc.response["Error"]["Code"] == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _session_of(answer: dict) -> str:
    """The Session ``answer`` carries, held to the model's 20 to 4096 character bound."""
    session = answer.get("Session")
    assert isinstance(session, str) and 20 <= len(session) <= 4096, (
        f"the EMAIL_OTP challenge session is not a 20-4096 character token: {len(session or '')} characters")
    return session


def _jwt(token: str, what: str) -> str:
    """``token`` after checking it is a three-part JWT."""
    assert re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", token), (
        f"the {what} access token ({len(token)} characters) is not a three-part JWT")
    return token


def _offered(idp, client_id: str, user: str) -> list[str]:
    """The first factors USER_AUTH offers ``user`` when no preference is named."""
    answer = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                               AuthParameters={"USERNAME": user})
    assert answer.get("ChallengeName") == "SELECT_CHALLENGE", f"USER_AUTH answered {answer!r}"
    return sorted(answer.get("AvailableChallenges", []))


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A SignInPolicy naming EMAIL_OTP lets a user sign in with only the emailed code; once
    UpdateUserPool drops EMAIL_OTP, USER_AUTH stops offering it and a preference for it falls back.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-email-sender.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_SignInPolicyType.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolSealsCodes", "Effect": "Allow",
             "Principal": {"Service": "cognito-idp.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:CreateGrant"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    key_arn = kms.create_key(Description=f"sim2real {CHECK} sender key", Policy=json.dumps(key_policy),
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    key_shape = (rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                 r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
    assert re.fullmatch(key_shape, key_arn), "CreateKey returned an ARN outside this account's key ARN shape"

    fn_name = ctx.unique_name("sim2real-pwless-sender")
    group = f"/aws/lambda/{fn_name}"
    role_name = ctx.unique_name("sim2real-pwless-role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: _delete_role(iam, r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="write-own-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"}]}))

    ctx.on_cleanup(lambda g=group: _reap_log_group(logs, g))
    fn_arn = _make_sender(lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda f=fn_name: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}", (
        "CreateFunction returned an ARN that does not name the function it created")
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwless-pool"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "EMAIL_OTP"]}},
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda p=pool_id: _delete_pool(idp, p))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned a pool id of {len(pool_id)} characters outside <region>_<alnum>")
    assert pool["Arn"] == f"arn:aws:cognito-idp:{ctx.region}:{ctx.account}:userpool/{pool_id}", (
        "CreateUserPool returned an ARN that does not name the pool it created")
    lam.add_permission(FunctionName=fn_name, StatementId="user-pool-sends",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"])
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="pwless-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a client id of {len(client_id)} characters off its pattern")

    user = ctx.unique_name("otp-user").lower()
    idp.sign_up(ClientId=client_id, Username=user, Password=_PASSWORD,
                UserAttributes=[{"Name": "email", "Value": f"success+{user}@simulator.amazonses.com"}])
    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=user)
    idp.admin_update_user_attributes(UserPoolId=pool_id, Username=user,
                                     UserAttributes=[{"Name": "email_verified", "Value": "true"}])

    offered = _offered(idp, client_id, user)
    assert offered == ["EMAIL_OTP", "PASSWORD", "PASSWORD_SRP"], (
        f"with PASSWORD and EMAIL_OTP in the sign-in policy USER_AUTH offered {offered!r}")

    once = ctx.client("cognito-idp", config=Config(retries={"max_attempts": 1, "mode": "standard"}))
    started = once.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                 AuthParameters={"USERNAME": user, "PREFERRED_CHALLENGE": "EMAIL_OTP"})
    assert started.get("ChallengeName") == "EMAIL_OTP", f"preferring EMAIL_OTP answered {started!r}"
    medium = started.get("ChallengeParameters", {}).get("CODE_DELIVERY_DELIVERY_MEDIUM")
    assert medium == "EMAIL", f"the EMAIL_OTP challenge names delivery medium {medium!r}"
    sealed = _sealed_codes(logs, group, user, _OTP_SOURCE, budget_s=_budget(ctx, 120.0))
    code = _unseal(kms, key_arn, sealed[-1])
    assert code.isdigit(), f"the delivered sign-in code is not numeric: {len(code)} characters"
    result = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="EMAIL_OTP", Session=_session_of(started),
        ChallengeResponses={"USERNAME": user, "EMAIL_OTP_CODE": code})
    assert "ChallengeName" not in result, f"the emailed code answered challenge {result!r}"
    who = idp.get_user(AccessToken=_jwt(result["AuthenticationResult"]["AccessToken"], "email OTP"))["Username"]
    assert who == user, f"the emailed code signed in as {who!r}, expected {user!r}"

    idp.update_user_pool(
        UserPoolId=pool_id, UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
        UserPoolTags={"sim2real": CHECK},
    )
    policy = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["SignInPolicy"]
    assert policy["AllowedFirstAuthFactors"] == ["PASSWORD"], f"the updated pool reads {policy!r}"

    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        offered = _offered(idp, client_id, user)
        if "EMAIL_OTP" not in offered or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert offered == ["PASSWORD", "PASSWORD_SRP"], f"after dropping EMAIL_OTP USER_AUTH offered {offered!r}"

    fallback = once.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                  AuthParameters={"USERNAME": user, "PREFERRED_CHALLENGE": "EMAIL_OTP"})
    assert fallback.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"preferring a dropped EMAIL_OTP answered {fallback!r}")
    left = sorted(fallback.get("AvailableChallenges", []))
    assert left == ["PASSWORD", "PASSWORD_SRP"], f"preferring a dropped EMAIL_OTP listed {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
