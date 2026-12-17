"""admin-password-email-mfa-wrong-code-rejected-sender-code-signs-in."""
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

CHECK = "admin-password-email-mfa-wrong-code-rejected-sender-code-signs-in"
GROUP = "email-mfa"
SERVICES = ["cognito-idp", "kms", "lambda"]

_BASELINE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_TAG = {"Key": "purpose", "Value": "email-mfa-sender"}
_PASSWORD = "Mfa-Sender-Pw-48!"
_LINE = "SENDER-EVENT "

# The trigger forwards the still-encrypted code; decryption happens on the caller's side.
_HANDLER = '''
import json

def handler(event, context):
    req = event.get("request") or {}
    print("SENDER-EVENT " + json.dumps({
        "source": event.get("triggerSource"),
        "user": event.get("userName"),
        "pool": event.get("userPoolId"),
        "type": req.get("type"),
        "code": req.get("code"),
        "probe": event.get("probe"),
    }))
    return {}
'''

# Encryption SDK algorithm suites: id -> (data key length, HKDF hash, key commitment).
_ESDK_SUITES = {
    0x0014: (16, None, False), 0x0046: (24, None, False), 0x0078: (32, None, False),
    0x0114: (16, hashes.SHA256, False), 0x0146: (24, hashes.SHA256, False),
    0x0178: (32, hashes.SHA256, False), 0x0214: (16, hashes.SHA256, False),
    0x0346: (24, hashes.SHA384, False), 0x0378: (32, hashes.SHA384, False),
    0x0478: (32, hashes.SHA512, True), 0x0578: (32, hashes.SHA512, True),
}


def _wait_s(ctx, cap: float) -> float:
    """A wait bound: ``cap`` seconds, shortened to what the runner leaves, never below 20 s."""
    left = ctx.time_left()
    return cap if left is None else max(20.0, min(cap, left - 60.0))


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


def _reap_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s")
            time.sleep(2)


def _delete_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _delete_pool(cog, pool_id: str) -> None:
    """Delete the pool and read it until it is gone, so its key and trigger outlive it."""
    cog.delete_user_pool(UserPoolId=pool_id)
    deadline = time.monotonic() + 60
    while True:
        try:
            cog.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"user pool {pool_id} still readable 60s after its delete")
        time.sleep(2)


def _baseline_domain(route53, sesv2) -> str:
    """The apex of the public zone tagged as the account's DNS baseline, verified in SES."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            zone_tags = route53.list_tags_for_resource(
                ResourceType="hostedzone", ResourceId=zone_id)["ResourceTagSet"]["Tags"]
            if _BASELINE_TAG in zone_tags:
                domain = zone["Name"].rstrip(".")
                verified = sesv2.get_email_identity(EmailIdentity=domain)["VerifiedForSendingStatus"]
                assert verified is True, f"the DNS baseline domain is not verified for sending: {verified!r}"
                return domain
    raise AssertionError(
        "missing DNS baseline: no public hosted zone carries the baseline tag, so the account "
        "has no verified domain for the pool to send from")


class _Buf:
    """A cursor over an Encryption SDK message."""

    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise AssertionError(f"truncated Encryption SDK message at byte {self.pos}")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def field(self) -> bytes:
        return self.take(self.uint(2))


def _decrypt_code(kms, blob_b64: str) -> tuple[str, str]:
    """Open the Encryption SDK message the trigger received: ``(plaintext, wrapping key ARN)``."""
    buf = _Buf(base64.b64decode(blob_b64))
    version = buf.uint(1)
    if version == 1:
        assert buf.uint(1) == 0x80, "Encryption SDK v1 message type is not 0x80"
    else:
        assert version == 2, f"unknown Encryption SDK message version {version}"
    suite_id = buf.uint(2)
    assert suite_id in _ESDK_SUITES, f"unknown Encryption SDK algorithm suite {suite_id:#06x}"
    key_len, kdf_hash, committing = _ESDK_SUITES[suite_id]
    message_id = buf.take(16 if version == 1 else 32)
    context = {}
    if buf.uint(2):
        for _ in range(buf.uint(2)):
            k = buf.field().decode()
            context[k] = buf.field().decode()
    wrapped = [(buf.field().decode(), buf.field().decode(), buf.field())
               for _ in range(buf.uint(2))]
    content_type = buf.uint(1)
    if version == 1:
        buf.take(4)
        iv_len, frame_len, commitment = buf.uint(1), buf.uint(4), b""
    else:
        iv_len, frame_len = 12, buf.uint(4)
        commitment = buf.take(32) if committing else b""
    header = buf.data[:buf.pos]
    header_iv = buf.take(iv_len) if version == 1 else bytes(12)
    header_tag = buf.take(16)

    kms_keys = [(info, edk) for provider, info, edk in wrapped if provider == "aws-kms"]
    assert len(kms_keys) == 1, f"expected one aws-kms data key, got providers {[w[0] for w in wrapped]!r}"
    key_arn, edk = kms_keys[0]
    data_key = kms.decrypt(CiphertextBlob=edk, KeyId=key_arn, EncryptionContext=context)["Plaintext"]

    sid = struct.pack(">H", suite_id)
    if committing:
        key = HKDF(hashes.SHA512(), 32, message_id, sid + b"DERIVEKEY").derive(data_key)
        check = HKDF(hashes.SHA512(), 32, message_id, b"COMMITKEY").derive(data_key)
        assert check == commitment, "the Encryption SDK key commitment does not match"
    elif kdf_hash:
        key = HKDF(kdf_hash(), key_len, None, sid + message_id).derive(data_key)
    else:
        key = data_key
    gcm = AESGCM(key)
    gcm.decrypt(header_iv, header_tag, header)

    def body_aad(label: str, seq: int, length: int) -> bytes:
        return message_id + label.encode() + struct.pack(">IQ", seq, length)

    parts = []
    if content_type == 2:
        while True:
            seq = buf.uint(4)
            if seq == 0xFFFFFFFF:
                seq = buf.uint(4)
                iv = buf.take(iv_len)
                size = buf.uint(4)
                sealed = buf.take(size) + buf.take(16)
                parts.append(gcm.decrypt(
                    iv, sealed, body_aad("AWSKMSEncryptionClient Final Frame", seq, size)))
                break
            iv = buf.take(iv_len)
            sealed = buf.take(frame_len) + buf.take(16)
            parts.append(gcm.decrypt(
                iv, sealed, body_aad("AWSKMSEncryptionClient Frame", seq, frame_len)))
    else:
        assert content_type == 1, f"unknown Encryption SDK content type {content_type}"
        iv = buf.take(iv_len)
        size = buf.uint(8)
        sealed = buf.take(size) + buf.take(16)
        parts.append(gcm.decrypt(
            iv, sealed, body_aad("AWSKMSEncryptionClient Single Block", 1, size)))
    return b"".join(parts).decode(), key_arn


class _SenderLog:
    """Reads the trigger's log lines once each, in arrival order."""

    def __init__(self, logs, group: str):
        self.logs, self.group, self.seen = logs, group, set()

    def fresh(self) -> list[dict]:
        out = []
        kwargs = {"logGroupName": self.group, "filterPattern": '"SENDER-EVENT"'}
        while True:
            try:
                page = self.logs.filter_log_events(**kwargs)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return out
                raise
            for ev in sorted(page["events"], key=lambda e: (e["timestamp"], e["eventId"])):
                if ev["eventId"] in self.seen or _LINE not in ev["message"]:
                    continue
                self.seen.add(ev["eventId"])
                out.append(json.loads(ev["message"].split(_LINE, 1)[1]))
            if not page.get("nextToken"):
                return out
            kwargs["nextToken"] = page["nextToken"]

    def next(self, ctx, match, what: str) -> dict:
        budget = _wait_s(ctx, 120.0)
        deadline = time.monotonic() + budget
        unmatched = []
        while True:
            for rec in self.fresh():
                if match(rec):
                    return rec
                unmatched.append(rec)
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"no {what} reached the trigger within {budget:.0f}s; other events: "
                    f"{[(r.get('source'), r.get('probe')) for r in unmatched]!r}")
            time.sleep(2)


def _refusal(fn) -> tuple[str, str, dict]:
    """``(code, message, response)`` of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"], exc.response
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _claims(token: str) -> dict:
    seg = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "requires:dns-baseline",
)
def run(ctx) -> None:
    """With email MFA on, admin password sign-in raises EMAIL_OTP and the custom sender receives a
    6-digit code under the pool's key; a wrong code is refused, the delivered one issues tokens.
    """
    cog, kms, lam = ctx.client("cognito-idp"), ctx.client("kms"), ctx.client("lambda")
    iam, logs, sesv2 = ctx.client("iam"), ctx.client("logs"), ctx.client("sesv2")
    account, region = ctx.account, ctx.region
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    domain = _baseline_domain(ctx.client("route53"), sesv2)

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "PoolEncryptsCodes", "Effect": "Allow",
             "Principal": {"Service": "cognito-idp.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:CreateGrant"], "Resource": "*",
             "Condition": {
                 "StringEquals": {"aws:SourceAccount": account},
                 "ArnLike": {"aws:SourceArn":
                             f"arn:{partition}:cognito-idp:{region}:{account}:userpool/*"}}},
        ],
    }
    key = kms.create_key(Description="email MFA sender code key",
                         Policy=json.dumps(key_policy),
                         Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}])["KeyMetadata"]
    key_arn = key["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"))
    assert re.fullmatch(rf"arn:{partition}:kms:{region}:{account}:key/[0-9a-f-]{{36}}", key_arn), (
        f"CreateKey returned an ARN of an unexpected shape: {key_arn!r}")

    fn_name = ctx.unique_name("mfa-fn-")
    group = f"/aws/lambda/{fn_name}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
    group_arn = f"arn:{partition}:logs:{region}:{account}:log-group:{group}"

    role_name = ctx.unique_name("mfa-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="write-own-log-group",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                            "Effect": "Allow",
                            "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                            "Resource": [group_arn, f"{group_arn}:*"]}]}))

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sender.py", _HANDLER)
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="sender.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=30, MemorySize=128, Tags={_TAG["Key"]: _TAG["Value"]})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # The function's log writes depend on the role's policy having propagated: prove the path
    # with a direct invocation before any code is sent through it.
    sender_log = _SenderLog(logs, group)
    budget = _wait_s(ctx, 120.0)
    deadline = time.monotonic() + budget
    probe_id = ctx.unique_name("probe-")
    seen_probe = False
    while not seen_probe:
        lam.invoke(FunctionName=fn_name, Payload=json.dumps({"probe": probe_id}).encode())
        for _ in range(5):
            if any(r.get("probe") == probe_id for r in sender_log.fresh()):
                seen_probe = True
                break
            time.sleep(2)
        if not seen_probe and time.monotonic() > deadline:
            raise AssertionError(f"the function's log line never appeared within {budget:.0f}s")

    # A pool may send from any address of a verified domain when SourceArn names the domain.
    sender_addr = f"mfa-from-{ctx.unique_name('')[:8]}@{domain}"
    source_arn = f"arn:{partition}:ses:{region}:{account}:identity/{domain}"

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("mfa-pool-"),
        UserPoolTier="ESSENTIALS",
        EmailConfiguration={"EmailSendingAccount": "DEVELOPER", "SourceArn": source_arn,
                            "From": sender_addr},
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
        UserPoolTags={_TAG["Key"]: _TAG["Value"]},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_pool(cog, pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{region}_[0-9A-Za-z]+", pool_id), f"pool id shape: {pool_id!r}"
    assert pool["UserPoolTier"] == "ESSENTIALS", f"pool tier: {pool['UserPoolTier']!r}"
    lam.add_permission(FunctionName=fn_name, StatementId="pool-sends-email",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=account)

    cog.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        EmailMfaConfiguration={"Message": "Your sign-in code is {####}", "Subject": "Sign-in code"})
    mfa = cog.get_user_pool_mfa_config(UserPoolId=pool_id)
    assert mfa["MfaConfiguration"] == "ON", f"pool MfaConfiguration: {mfa['MfaConfiguration']!r}"
    assert mfa.get("EmailMfaConfiguration", {}).get("Subject") == "Sign-in code", (
        f"pool EmailMfaConfiguration: {mfa.get('EmailMfaConfiguration')!r}")

    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="mfa-admin-client", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: cog.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-z]{26}", client_id), f"client id shape: {client_id!r}"

    username = "mfa-reader"
    recipient = f"mfa-user-{ctx.unique_name('')[:8]}@{domain}"
    sub = next(a["Value"] for a in cog.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": recipient},
                        {"Name": "email_verified", "Value": "true"}],
    )["User"]["Attributes"] if a["Name"] == "sub")
    ctx.on_cleanup(_teardown(lambda: cog.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sub), (
        f"AdminCreateUser returned a sub of an unexpected shape: {sub!r}")
    cog.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    cog.admin_set_user_mfa_preference(UserPoolId=pool_id, Username=username,
                                      EmailMfaSettings={"Enabled": True, "PreferredMfa": True})
    user = cog.admin_get_user(UserPoolId=pool_id, Username=username)
    assert user.get("PreferredMfaSetting") == "EMAIL_OTP", (
        f"PreferredMfaSetting after the preference call: {user.get('PreferredMfaSetting')!r}")
    assert user.get("UserMFASettingList") == ["EMAIL_OTP"], (
        f"UserMFASettingList: {user.get('UserMFASettingList')!r}")

    # Each sign-in attempt sends a code, so a refused attempt is never re-sent.
    signin = ctx.client("cognito-idp", config=Config(retries={"max_attempts": 1}))

    def challenge(step: str) -> tuple[str, str]:
        try:
            resp = signin.admin_initiate_auth(
                UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD})
        except ClientError as exc:
            raise AssertionError(
                f"{step} password sign-in was refused: {exc.response['Error']!r}; trigger events "
                f"{[(r.get('source'), r.get('probe')) for r in sender_log.fresh()]!r}")
        assert resp.get("ChallengeName") == "EMAIL_OTP", (
            f"password sign-in answered {resp.get('ChallengeName')!r}, expected EMAIL_OTP")
        assert "AuthenticationResult" not in resp, "tokens were issued before the MFA answer"
        medium = resp["ChallengeParameters"].get("CODE_DELIVERY_DELIVERY_MEDIUM")
        assert medium == "EMAIL", f"CODE_DELIVERY_DELIVERY_MEDIUM: {medium!r}"
        event = sender_log.next(
            ctx, lambda r: r.get("source") == "CustomEmailSender_Authentication"
            and r.get("user") == username, "CustomEmailSender_Authentication event")
        assert event["pool"] == pool_id and event["type"] == "customEmailSenderRequestV1", (
            f"trigger event names pool match={event['pool'] == pool_id}, type {event['type']!r}")
        code, wrapping_key = _decrypt_code(kms, event["code"])
        assert wrapping_key == key_arn, "the code was not encrypted under the pool's KMSKeyID"
        assert re.fullmatch(r"\d{6}", code), (
            f"the email MFA code is {len(code)} characters, digits={code.isdigit()}; expected 6 digits")
        return resp["Session"], code

    session, code = challenge("first")
    wrong = "".join(str((int(d) + 3) % 10) for d in code)
    err, msg, refused = _refusal(lambda: cog.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="EMAIL_OTP", Session=session,
        ChallengeResponses={"USERNAME": username, "EMAIL_OTP_CODE": wrong}))
    assert (err, msg) == ("CodeMismatchException", "Invalid code or auth state for the user."), (
        f"a wrong email MFA code was refused with {(err, msg)!r}")
    status = refused["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 400, f"the wrong-code refusal answered HTTP {status}, expected 400"
    assert "AuthenticationResult" not in refused, "tokens accompanied the refusal"

    session, code = challenge("second")
    result = cog.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="EMAIL_OTP", Session=session,
        ChallengeResponses={"USERNAME": username, "EMAIL_OTP_CODE": code})
    tokens = result.get("AuthenticationResult") or {}
    assert tokens.get("AccessToken") and tokens.get("IdToken"), (
        f"the delivered code issued token keys {sorted(tokens)!r}, challenge {result.get('ChallengeName')!r}")
    refresh = tokens.get("RefreshToken")
    assert isinstance(refresh, str) and refresh, f"RefreshToken is {type(refresh).__name__}, empty or absent"
    assert tokens.get("TokenType") == "Bearer", f"TokenType: {tokens.get('TokenType')!r}"
    expires = tokens.get("ExpiresIn")
    assert isinstance(expires, int) and expires > 0, f"ExpiresIn: {expires!r}"
    me = cog.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == username, f"GetUser with the issued token names {me['Username']!r}"
    id_claims = _claims(tokens["IdToken"])
    assert id_claims.get("sub") == sub and id_claims.get("token_use") == "id", (
        f"ID token sub matches={id_claims.get('sub') == sub}, token_use={id_claims.get('token_use')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
