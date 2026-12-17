"""user-auth-sms-otp-wrong-code-rejected-while-the-delivered-code-signs-in."""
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

CHECK = "user-auth-sms-otp-wrong-code-rejected-while-the-delivered-code-signs-in"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_PHONE = "+12065550142"
_PASSWORD = "Qx7!vLm2#pRt9-Zw"
_TRIGGER = "CustomSMSSender_Authentication"

_SENDER_SOURCE = """\
import json


def handler(event, context):
    print(json.dumps({"source": event.get("triggerSource"), "user": event.get("userName"),
                      "code": event.get("request", {}).get("code")}))
    return event
"""

# Algorithm suite id -> (HKDF hash or None, key committing) for the AES-256-GCM suites.
_SUITES = {
    0x0078: (None, False),
    0x0178: (hashes.SHA256, False),
    0x0378: (hashes.SHA384, False),
    0x0478: (hashes.SHA512, True),
    0x0578: (hashes.SHA512, True),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


class _Bytes:
    """A big-endian cursor over an encrypted message."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise AssertionError(f"encrypted code truncated: wanted {n} bytes at {self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def num(self, fmt: str) -> int:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def field(self) -> bytes:
        return self.take(self.num(">H"))


def _open_code(kms, key_arn: str, blob: bytes) -> str:
    """Decrypt an AWS Encryption SDK message whose data key is wrapped by ``key_arn``."""
    r = _Bytes(blob)
    version = r.num(">B")
    assert version in (1, 2), f"unknown encrypted-message version {version}"
    if version == 1:
        assert r.num(">B") == 0x80, "version 1 message is not of the customer-authenticated type"
    suite = r.num(">H")
    assert suite in _SUITES, f"unexpected algorithm suite 0x{suite:04x}"
    kdf_hash, committing = _SUITES[suite]
    message_id = r.take(16 if version == 1 else 32)
    context = {}
    aad = _Bytes(r.field())
    if aad.data:
        for _ in range(aad.num(">H")):
            k = aad.field().decode()
            context[k] = aad.field().decode()
    wrapped = []
    for _ in range(r.num(">H")):
        provider, info, ciphertext = r.field(), r.field(), r.field()
        wrapped.append((provider, info, ciphertext))
    framed = r.num(">B") == 2
    if version == 1:
        r.take(4)
        iv_len = r.num(">B")
    else:
        iv_len = 12
    frame_len = r.num(">I")
    commitment = r.take(32) if version == 2 else b""
    header = blob[:r.pos]
    header_iv = r.take(iv_len) if version == 1 else bytes(12)
    header_tag = r.take(16)

    kms_keys = [w for w in wrapped if w[0] == b"aws-kms" and w[1].decode() == key_arn]
    assert kms_keys, f"no data key wrapped by the trigger's key; providers {[w[0] for w in wrapped]!r}"
    data_key = kms.decrypt(CiphertextBlob=kms_keys[0][2], KeyId=key_arn,
                           EncryptionContext=context)["Plaintext"]
    if kdf_hash is None:
        key = data_key
    elif committing:
        key = HKDF(kdf_hash(), 32, message_id, struct.pack(">H", suite) + b"DERIVEKEY").derive(data_key)
        commit = HKDF(kdf_hash(), 32, message_id, b"COMMITKEY").derive(data_key)
        assert commit == commitment, "the message's key commitment does not match its data key"
    else:
        key = HKDF(kdf_hash(), 32, None, struct.pack(">H", suite) + message_id).derive(data_key)
    gcm = AESGCM(key)
    gcm.decrypt(header_iv, header_tag, header)

    plain = b""
    if framed:
        while True:
            seq = r.num(">I")
            final = seq == 0xFFFFFFFF
            if final:
                seq = r.num(">I")
            iv = r.take(iv_len)
            size = r.num(">I") if final else frame_len
            body = r.take(size) + r.take(16)
            label = b"AWSKMSEncryptionClient Final Frame" if final else b"AWSKMSEncryptionClient Frame"
            plain += gcm.decrypt(iv, body, message_id + label + struct.pack(">IQ", seq, size))
            if final:
                break
    else:
        iv = r.take(iv_len)
        size = r.num(">Q")
        body = r.take(size) + r.take(16)
        label = b"AWSKMSEncryptionClient Single Block"
        plain = gcm.decrypt(iv, body, message_id + label + struct.pack(">IQ", 1, size))
    return plain.decode()


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _wait_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(15.0, min(cap, left - 60.0))


def _delivered_codes(logs, group: str, user: str, *, budget_s: float) -> list[str]:
    """The encrypted codes the sender trigger logged for ``user``, polled until one appears."""
    deadline = time.monotonic() + budget_s
    while True:
        found = []
        try:
            pages = logs.get_paginator("filter_log_events").paginate(
                logGroupName=group, filterPattern=f'"{_TRIGGER}"')
            for page in pages:
                for ev in page["events"]:
                    line = ev["message"].strip()
                    if line.startswith("{"):
                        rec = json.loads(line)
                        if rec.get("source") == _TRIGGER and rec.get("user") == user:
                            found.append(rec["code"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the custom SMS sender logged no {_TRIGGER} event in {budget_s:.0f}s")
        time.sleep(2)


def _create_function(lam, name: str, role_arn: str, *, budget_s: float) -> str:
    """Create the sender function, retrying while the new execution role propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip(_SENDER_SOURCE)}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or "assume" not in msg:
                raise
            if attempt == 9 or delay > budget_s:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


def _create_pool(idp, args: dict, *, budget_s: float) -> dict:
    """Create the pool, retrying while its new SMS role becomes assumable by Cognito."""
    delay, deadline = 2.0, time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return idp.create_user_pool(**args)["UserPool"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidSmsRoleTrustRelationshipException",
                                                     "InvalidSmsRoleAccessPolicyException"):
                raise
            if attempt == 9 or time.monotonic() + delay > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """USER_AUTH on an Essentials pool offers SMS_OTP, sends its code through the custom SMS sender,
    refuses a wrong SMS_OTP_CODE with CodeMismatchException and issues tokens for the delivered code.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-custom-sms-sender.html
    """
    idp = ctx.client("cognito-idp")
    lam = ctx.client("lambda")
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-smsotp-")
    group = f"/aws/lambda/{name}"

    key_arn = kms.create_key(Description=f"{name} custom SMS sender key",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
                             "NotFoundException"))
    assert key_arn.startswith(f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"), (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}")

    role_arn = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="write-own-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-own-logs"),
                             "NoSuchEntity"))

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    fn_arn = _create_function(lam, name, role_arn, budget_s=_wait_s(ctx, 90))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    assert fn_arn == f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}", (
        f"CreateFunction returned an unexpected ARN shape: {fn_arn!r}")
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 45})

    pool_args = dict(
        PoolName=name, UserPoolTier="ESSENTIALS", UserPoolTags={"sim2real": CHECK},
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "SMS_OTP"]}},
        LambdaConfig={"CustomSMSSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
    )
    try:
        stray = idp.create_user_pool(**pool_args)["UserPool"]["Id"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_teardown(lambda p=stray: idp.delete_user_pool(UserPoolId=p),
                                 "ResourceNotFoundException"))
        raise AssertionError("SMS_OTP was accepted as a first factor on a pool with no SmsConfiguration")
    assert got == ("InvalidParameterException", "SMS_OTP can not be configured as AuthFactor as user "
                   "pool is missing valid SMS configuration."), (
        f"SMS_OTP without an SmsConfiguration gave {got!r}")

    sms_role = f"{name}-sms"
    sms_role_arn = iam.create_role(
        RoleName=sms_role, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "cognito-idp.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": name, "aws:SourceAccount": ctx.account}}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sms_role), "NoSuchEntity"))
    assert sms_role_arn == f"arn:aws:iam::{ctx.account}:role/{sms_role}", (
        f"CreateRole returned an unexpected ARN shape: {sms_role_arn!r}")
    # Cognito requires a role that may publish SMS; the custom sender trigger replaces that delivery.
    iam.put_role_policy(RoleName=sms_role, PolicyName="sms-publish", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sns:Publish", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=sms_role, PolicyName="sms-publish"),
                             "NoSuchEntity"))
    pool_args["SmsConfiguration"] = {"SnsCallerArn": sms_role_arn, "ExternalId": name,
                                     "SnsRegion": ctx.region}
    pool = _create_pool(idp, pool_args, budget_s=_wait_s(ctx, 90))
    pool_id = pool["Id"]

    def _delete_pool(pid=pool_id) -> None:
        idp.delete_user_pool(UserPoolId=pid)
        # The key is scheduled for deletion only once the pool that encrypts with it reads gone.
        deadline = time.monotonic() + 60
        while True:
            try:
                idp.describe_user_pool(UserPoolId=pid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise AssertionError("the deleted user pool still reads after 60s")
            time.sleep(2)

    ctx.on_cleanup(_teardown(_delete_pool, "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an id of unexpected shape: {pool_id!r}")
    lam.add_permission(FunctionName=name, StatementId="cognito-sms-sender",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)

    described = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert described.get("UserPoolTier") == "ESSENTIALS", (
        f"pool tier is {described.get('UserPoolTier')!r}, expected 'ESSENTIALS'")
    sms = described.get("SmsConfiguration", {})
    assert sms.get("SnsCallerArn") == sms_role_arn and sms.get("ExternalId") == name, (
        f"the pool's SmsConfiguration reads back as {sms!r}")

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=name, GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), (
        f"CreateUserPoolClient returned an id of unexpected shape: {client_id!r}")

    user = ctx.unique_name("otp-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "phone_number", "Value": _PHONE},
                        {"Name": "phone_number_verified", "Value": "true"}])
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)

    choices = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                AuthParameters={"USERNAME": user})
    assert choices["ChallengeName"] == "SELECT_CHALLENGE", (
        f"USER_AUTH with only a username answered {choices['ChallengeName']!r}, not SELECT_CHALLENGE")
    offered = choices.get("AvailableChallenges", [])
    assert sorted(offered) == ["PASSWORD", "PASSWORD_SRP", "SMS_OTP"], (
        f"AvailableChallenges is {offered!r}, expected PASSWORD, PASSWORD_SRP and SMS_OTP")

    started = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_AUTH",
                                AuthParameters={"USERNAME": user, "PREFERRED_CHALLENGE": "SMS_OTP"})
    params = started.get("ChallengeParameters", {})
    assert started["ChallengeName"] == "SMS_OTP", (
        f"PREFERRED_CHALLENGE SMS_OTP answered {started['ChallengeName']!r}, not SMS_OTP")
    assert params.get("CODE_DELIVERY_DELIVERY_MEDIUM") == "SMS", (
        f"SMS_OTP challenge delivery medium is {params.get('CODE_DELIVERY_DELIVERY_MEDIUM')!r}")
    masked = "+" + "*" * (len(_PHONE) - 5) + _PHONE[-4:]
    assert params.get("CODE_DELIVERY_DESTINATION") == masked, (
        f"SMS_OTP delivery destination is {params.get('CODE_DELIVERY_DESTINATION')!r}, expected {masked!r}")
    session = started["Session"]

    sealed = _delivered_codes(logs, group, user, budget_s=_wait_s(ctx, 120))
    code = _open_code(kms, key_arn, base64.b64decode(sealed[0]))
    assert len(code) == 8 and code.isdigit(), (
        f"the delivered SMS OTP is not 8 digits: {len(code)} characters, numeric={code.isdigit()}")
    wrong = "".join(str((int(c) + 1) % 10) for c in code)

    got = _refusal(lambda: idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SMS_OTP", Session=session,
        ChallengeResponses={"USERNAME": user, "SMS_OTP_CODE": wrong}))
    assert got == ("CodeMismatchException", "Invalid code or auth state for the user."), (
        f"a wrong SMS_OTP_CODE gave {got!r}")

    tokens = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SMS_OTP", Session=session,
        ChallengeResponses={"USERNAME": user, "SMS_OTP_CODE": code})
    result = tokens.get("AuthenticationResult")
    assert result and result.get("AccessToken") and result.get("IdToken"), (
        f"the delivered code issued no tokens; response keys {sorted(tokens)!r}")

    me = idp.get_user(AccessToken=result["AccessToken"])
    attrs = {a["Name"]: a["Value"] for a in me["UserAttributes"]}
    assert me["Username"] == user and attrs.get("phone_number") == _PHONE, (
        f"the access token resolves to {me['Username']!r} with phone {attrs.get('phone_number')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
