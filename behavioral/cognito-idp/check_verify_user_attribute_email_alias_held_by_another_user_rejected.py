"""verify-user-attribute-email-alias-held-by-another-user-rejected."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-email-alias-held-by-another-user-rejected"
GROUP = "attribute-verification"
SERVICES = ["cognito-idp"]

_PASSWORD = "Vx9!heron-Basalt-63"
_TAG = {"Key": "sim2real", "Value": CHECK}

# The trigger forwards the still-encrypted code to the check's own queue and returns.
_SENDER_SOURCE = """import json
import boto3

_SQS = boto3.client("sqs")
_SINK = {sink!r}


def handler(event, context):
    _SQS.send_message(QueueUrl=_SINK, MessageBody=json.dumps({{
        "trigger": event.get("triggerSource"),
        "user": event.get("userName"),
        "code": (event.get("request") or {{}}).get("code"),
    }}))
    return event
"""


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _read_u16(buf: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(buf):
        raise AssertionError(f"encrypted code ends early at byte {pos}")
    return struct.unpack(">H", buf[pos:pos + 2])[0], pos + 2


def _read(buf: bytes, pos: int, n: int) -> tuple[bytes, int]:
    if pos + n > len(buf):
        raise AssertionError(f"encrypted code ends early at byte {pos} (needs {n})")
    return buf[pos:pos + n], pos + n


def _decrypt_code(kms, key_arn: str, blob: bytes) -> str:
    """Plaintext of a code sealed in the AWS Encryption SDK message format under ``key_arn``."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    version = blob[0]
    assert version in (1, 2), f"encrypted code has message format version {version!r}"
    pos = 2 if version == 1 else 1
    suite, pos = _read_u16(blob, pos)
    message_id, pos = _read(blob, pos, 16 if version == 1 else 32)
    aad_len, pos = _read_u16(blob, pos)
    aad, pos = _read(blob, pos, aad_len)
    context: dict[str, str] = {}
    if aad_len:
        pairs, apos = _read_u16(aad, 0)
        for _ in range(pairs):
            klen, apos = _read_u16(aad, apos)
            key, apos = _read(aad, apos, klen)
            vlen, apos = _read_u16(aad, apos)
            value, apos = _read(aad, apos, vlen)
            context[key.decode()] = value.decode()
    edk_count, pos = _read_u16(blob, pos)
    wrapped = []
    for _ in range(edk_count):
        plen, pos = _read_u16(blob, pos)
        provider, pos = _read(blob, pos, plen)
        ilen, pos = _read_u16(blob, pos)
        _, pos = _read(blob, pos, ilen)
        elen, pos = _read_u16(blob, pos)
        edk, pos = _read(blob, pos, elen)
        if provider == b"aws-kms":
            wrapped.append(edk)
    assert wrapped, "the encrypted code carries no data key wrapped by KMS"
    content_type, pos = _read(blob, pos, 1)
    if version == 1:
        _, pos = _read(blob, pos, 5)
    frame_raw, pos = _read(blob, pos, 4)
    commitment = b""
    if version == 2:
        commitment, pos = _read(blob, pos, 32)
    header_end = pos
    header_iv = b"\x00" * 12
    if version == 1:
        header_iv, pos = _read(blob, pos, 12)
    header_tag, pos = _read(blob, pos, 16)

    data_key = kms.decrypt(CiphertextBlob=wrapped[0], EncryptionContext=context,
                           KeyId=key_arn)["Plaintext"]
    suite_id = struct.pack(">H", suite)
    if suite in (0x0478, 0x0578):
        aes_key = HKDF(hashes.SHA512(), 32, message_id, suite_id + b"DERIVEKEY").derive(data_key)
        commit = HKDF(hashes.SHA512(), 32, message_id, b"COMMITKEY").derive(data_key)
        assert commit == commitment, "the encrypted code's key commitment does not match its key"
    elif suite in (0x0178, 0x0378):
        digest = hashes.SHA256() if suite == 0x0178 else hashes.SHA384()
        aes_key = HKDF(digest, 32, None, suite_id + message_id).derive(data_key)
    else:
        raise AssertionError(f"encrypted code uses algorithm suite 0x{suite:04x}")
    gcm = AESGCM(aes_key)
    gcm.decrypt(header_iv, header_tag, blob[:header_end])

    if content_type == b"\x01":
        iv, pos = _read(blob, pos, 12)
        raw_len, pos = _read(blob, pos, 8)
        body, pos = _read(blob, pos, struct.unpack(">Q", raw_len)[0] + 16)
        label = message_id + b"AWSKMSEncryptionClient Single Block" + struct.pack(">I", 1) + raw_len
        return gcm.decrypt(iv, body, label).decode()
    plain = b""
    while True:
        marker, pos = _read(blob, pos, 4)
        final = marker == b"\xff\xff\xff\xff"
        seq = marker
        if final:
            seq, pos = _read(blob, pos, 4)
        iv, pos = _read(blob, pos, 12)
        if final:
            raw_len, pos = _read(blob, pos, 4)
            length = struct.unpack(">I", raw_len)[0]
            label = b"AWSKMSEncryptionClient Final Frame"
        else:
            length = struct.unpack(">I", frame_raw)[0]
            label = b"AWSKMSEncryptionClient Frame"
        body, pos = _read(blob, pos, length + 16)
        plain += gcm.decrypt(iv, body, message_id + label + seq + struct.pack(">Q", length))
        if final:
            return plain.decode()


def _delivered_code(ctx, sqs, kms, queue_url: str, key_arn: str, user: str, trigger: str) -> str:
    """The decrypted code of the first sender invocation for ``user`` and ``trigger``."""
    deadline = time.monotonic() + max(30.0, min(120.0, _time_left(ctx) - 60.0))
    seen = []
    while True:
        batch = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10,
                                    WaitTimeSeconds=2).get("Messages", [])
        for msg in batch:
            body = json.loads(msg["Body"])
            seen.append((body.get("trigger"), body.get("user")))
            if body.get("user") == user and body.get("trigger") == trigger and body.get("code"):
                return _decrypt_code(kms, key_arn, base64.b64decode(body["code"]))
        if time.monotonic() > deadline:
            raise AssertionError(f"no {trigger} code reached the sender for one user; saw {seen!r}")


def _attrs(cog, pool_id: str, username: str) -> dict:
    user = cog.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]} | {"_username": user["Username"]}


def _create_function(lam, name: str, role_arn: str, code: bytes) -> str:
    """Create the sender; a just-created role may not be assumable yet, so retry a few times."""
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": code}, Timeout=15, MemorySize=128, Tags={_TAG["Key"]: _TAG["Value"]},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With email updates held until verified, verifying an address another user holds as a verified
    alias is refused with AliasExistsException, even with the real code; the alias stays put.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerifyUserAttribute.html
    """
    try:
        import cryptography  # noqa: F401  (decrypts the sealed codes)
    except ImportError as exc:
        from fidelity_tests_runner import RequiredToolMissing

        raise RequiredToolMissing(["cryptography"], what="python module") from exc
    cog = ctx.client("cognito-idp")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "UserPoolSealsCodes", "Effect": "Allow",
             "Principal": {"Service": "cognito-idp.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:CreateGrant"], "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}},
        ],
    }
    key_arn = kms.create_key(
        Description="sim2real code sealing key for a user pool sender",
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": _TAG["Key"], "TagValue": _TAG["Value"]}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-codes-"),
                                 tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda q=queue_url: sqs.delete_queue(QueueUrl=q),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-sender-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="forward-codes", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="forward-codes"),
        "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-sender-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SENDER_SOURCE.format(sink=queue_url))
    fn_arn = _create_function(lam, fn, role_arn, buf.getvalue())
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))

    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-alias-"),
        AliasAttributes=["email"],
        AutoVerifiedAttributes=["email"],
        UserAttributeUpdateSettings={"AttributesRequireVerificationBeforeUpdate": ["email"]},
        LambdaConfig={"CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
                      "KMSKeyID": key_arn},
        UserPoolTags={_TAG["Key"]: _TAG["Value"]},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: cog.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    lam.add_permission(FunctionName=fn, StatementId="user-pool-sender",
                       Action="lambda:InvokeFunction", Principal="cognito-idp.amazonaws.com",
                       SourceArn=pool["Arn"], SourceAccount=ctx.account)
    client_id = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName="alias-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    label = ctx.unique_name("a").split("-")[-1]
    held = f"success+held-{label}@simulator.amazonses.com"
    owner, claimant, control = (f"{who}-{label}" for who in ("owner", "claimant", "control"))
    starting = {owner: held, claimant: f"success+claim-{label}@simulator.amazonses.com",
                control: f"success+ctl-{label}@simulator.amazonses.com"}
    for name, email in starting.items():
        cog.admin_create_user(
            UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "email", "Value": email},
                            {"Name": "email_verified", "Value": "true"}])
        cog.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_PASSWORD,
                                    Permanent=True)

    def token(name: str) -> str:
        return cog.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _PASSWORD},
        )["AuthenticationResult"]["AccessToken"]

    trigger = "CustomEmailSender_UpdateUserAttribute"

    # Legal neighbour: an address no one holds verifies with its real code.
    free = f"success+free-{label}@simulator.amazonses.com"
    control_token = token(control)
    cog.update_user_attributes(AccessToken=control_token,
                               UserAttributes=[{"Name": "email", "Value": free}])
    control_code = _delivered_code(ctx, sqs, kms, queue_url, key_arn, control, trigger)
    cog.verify_user_attribute(AccessToken=control_token, AttributeName="email", Code=control_code)
    after_control = _attrs(cog, pool_id, control)
    assert (after_control.get("email"), after_control.get("email_verified")) == (free, "true"), (
        f"the control user's new address should be verified, got {after_control!r}")

    claimant_token = token(claimant)
    cog.update_user_attributes(AccessToken=claimant_token,
                               UserAttributes=[{"Name": "email", "Value": held}])
    claim_code = _delivered_code(ctx, sqs, kms, queue_url, key_arn, claimant, trigger)
    got = _refusal(lambda: cog.verify_user_attribute(
        AccessToken=claimant_token, AttributeName="email", Code=claim_code))
    assert got == ("AliasExistsException", "User account already exists for the alias."), (
        f"verifying an address another user holds as a verified alias gave {got!r}")

    claimant_now = _attrs(cog, pool_id, claimant)
    assert (claimant_now.get("email"), claimant_now.get("email_verified")) == (
        starting[claimant], "true"), (
        f"the claimant should keep its original verified address, got {claimant_now!r}")
    by_alias = _attrs(cog, pool_id, held)
    assert by_alias["_username"] == owner, (
        f"the address should still resolve to its owner, resolved to another user "
        f"(owner match: {by_alias['_username'] == owner}, claimant match: "
        f"{by_alias['_username'] == claimant})")
    assert by_alias.get("email_verified") == "true", (
        f"the owner's address should stay verified, got {by_alias.get('email_verified')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
