"""confirm-sign-up-verified-email-alias-taken-rejected."""
from __future__ import annotations

import base64
import io
import json
import struct
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-sign-up-verified-email-alias-taken-rejected"
GROUP = "sign-up-aliases"
SERVICES = ["cognito-idp", "kms", "lambda", "sqs"]

_DELIVERY_WAIT_S = 240
_ALIAS_TAKEN = "An account with the email already exists."
_CODE_SPENT = "Invalid code provided, please request a code again."
_PASSWORD = "Corr3ct-Horse-Battery!"

# The sender forwards each encrypted code to the queue; it holds no logging permission.
_SENDER = """
import json, os, boto3
_sqs = boto3.client("sqs")

def handler(event, context):
    _sqs.send_message(
        QueueUrl=os.environ["CODE_QUEUE"],
        MessageBody=json.dumps({
            "source": event["triggerSource"],
            "user": event["userName"],
            "code": event["request"].get("code"),
        }),
    )
    return event
"""

# Algorithm suite -> (HKDF digest name, committing message format).
_SUITES = {0x0378: ("SHA384", False), 0x0578: ("SHA512", True)}


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(delete, *missing_codes):
    """Cleanup that runs delete() and tolerates only the resource's own not-found codes."""

    def _do():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing_codes:
                raise

    return _do


def _open_code(kms, blob_b64):
    """Plaintext of an Encryption SDK message whose data key KMS wraps (framed body)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    data = base64.b64decode(blob_b64)
    at = 0

    def take(n):
        nonlocal at
        chunk = data[at:at + n]
        assert len(chunk) == n, f"encrypted code is truncated at byte {at}"
        at += n
        return chunk

    def u16():
        return struct.unpack(">H", take(2))[0]

    def u32():
        return struct.unpack(">I", take(4))[0]

    version = take(1)[0]
    if version == 1:
        take(1)
    suite = u16()
    assert suite in _SUITES, f"encrypted code uses unexpected algorithm suite {suite:#06x}"
    digest, committing = _SUITES[suite]
    assert committing == (version == 2), f"suite {suite:#06x} in message version {version}"
    message_id = take(32 if committing else 16)
    context = {}
    if u16():
        for _ in range(u16()):
            name = take(u16()).decode()
            context[name] = take(u16()).decode()
    wrapped = []
    for _ in range(u16()):
        provider = take(u16()).decode()
        take(u16())
        wrapped.append((provider, take(u16())))
    assert take(1)[0] == 2, "encrypted code is not a framed message"
    if committing:
        frame_len = u32()
        take(32 + 16)
    else:
        take(4)
        iv_len = take(1)[0]
        frame_len = u32()
        take(iv_len + 16)
    kms_keys = [blob for provider, blob in wrapped if provider == "aws-kms"]
    assert kms_keys, f"no KMS-wrapped data key among providers {[p for p, _ in wrapped]!r}"
    data_key = kms.decrypt(CiphertextBlob=kms_keys[0], EncryptionContext=context)["Plaintext"]
    algorithm = getattr(hashes, digest)()
    suite_id = struct.pack(">H", suite)
    if committing:
        hkdf = HKDF(algorithm=algorithm, length=32, salt=message_id, info=suite_id + b"DERIVEKEY")
    else:
        hkdf = HKDF(algorithm=algorithm, length=32, salt=None, info=suite_id + message_id)
    cipher = AESGCM(hkdf.derive(data_key))
    plain = b""
    while True:
        seq = u32()
        final = seq == 0xFFFFFFFF
        if final:
            seq = u32()
        iv = take(12)
        size = u32() if final else frame_len
        label = b"AWSKMSEncryptionClient Final Frame" if final else b"AWSKMSEncryptionClient Frame"
        aad = message_id + label + struct.pack(">IQ", seq, size)
        plain += cipher.decrypt(iv, take(size) + take(16), aad)
        if final:
            return plain.decode()


def _code_for(ctx, sqs, kms, queue_url, user, source):
    """Wait for the sender to forward `user`'s code of trigger `source`, and decrypt it."""
    left = ctx.time_left()
    budget = _DELIVERY_WAIT_S if left is None else min(_DELIVERY_WAIT_S, left - 60)
    deadline = time.monotonic() + budget
    seen = []
    while time.monotonic() < deadline:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        for message in got.get("Messages", []):
            body = json.loads(message["Body"])
            seen.append((body["source"], body["user"]))
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=message["ReceiptHandle"])
            if body["user"] == user and body["source"] == source:
                return _open_code(kms, body["code"])
    raise AssertionError(f"no {source} code for the new user arrived; deliveries seen {seen!r}")


def _attrs(idp, pool_id, username):
    """The user's attributes, by name."""
    got = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in got}


def _sender_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sender.py", _SENDER)
    return buf.getvalue()


def _drop_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="forward-codes")
    iam.delete_role(RoleName=role)


def _delete_pool(idp, pool_id):
    """Delete the pool and wait until it no longer describes, so its key may then retire."""
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for attempt in range(10):
        try:
            idp.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"user pool {pool_id} still describes after its deletion")


def _sender_function(ctx, lam, role_arn, queue_url):
    """Create the sender; a just-created role takes a few seconds to become assumable."""
    name = ctx.unique_name("sim2real-code-fwd-")
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="sender.handler",
                Code={"ZipFile": _sender_zip()},
                Timeout=10,
                Environment={"Variables": {"CODE_QUEUE": queue_url}},
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(
        _gone_ok(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name, arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ConfirmSignUp with the real code refuses to verify an email another user holds as a verified
    alias, spends that code and changes neither user; the same unforced call confirms a user whose
    email is unclaimed, and a resent code with ForceAliasCreation moves the alias to the new user."""
    idp = ctx.client("cognito-idp")
    kms = ctx.client("kms")
    lam = ctx.client("lambda")
    sqs = ctx.client("sqs")
    iam = ctx.client("iam")

    key = kms.create_key(
        Description=ctx.unique_name("sim2real-code-key-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key["KeyId"], PendingWindowInDays=7))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-codes-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(
        _gone_ok(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    role = ctx.unique_name("sim2real-code-fwd-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="forward-codes",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": queue_arn}],
        }),
    )
    fn_name, fn_arn = _sender_function(ctx, lam, role_arn, queue_url)

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-alias-pool-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AliasAttributes=["email"],
        AutoVerifiedAttributes=["email"],
        LambdaConfig={
            "CustomEmailSender": {"LambdaVersion": "V1_0", "LambdaArn": fn_arn},
            "KMSKeyID": key["Arn"],
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(lambda: _delete_pool(idp, pool_id))
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="cognito-sends-codes",
        Action="lambda:InvokeFunction",
        Principal="cognito-idp.amazonaws.com",
        SourceArn=pool["Arn"],
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-alias-app-")
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    email = f"success+{ctx.unique_name('alias')}@simulator.amazonses.com"
    owner = ctx.unique_name("sim2real-alias-owner-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=owner,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email}, {"Name": "email_verified", "Value": "true"}],
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=owner),
            "UserNotFoundException", "ResourceNotFoundException",
        )
    )

    def sign_up(username, address):
        idp.sign_up(
            ClientId=client_id,
            Username=username,
            Password=_PASSWORD,
            UserAttributes=[{"Name": "email", "Value": address}],
        )
        ctx.on_cleanup(
            _gone_ok(
                lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                "UserNotFoundException", "ResourceNotFoundException",
            )
        )
        got = _code_for(ctx, sqs, kms, queue_url, username, "CustomEmailSender_SignUp")
        assert got.isdigit() and len(got) == 6, f"the decrypted confirmation code is {got!r}"
        return got

    def confirm(username, with_code, force):
        return idp.confirm_sign_up(
            ClientId=client_id, Username=username, ConfirmationCode=with_code,
            ForceAliasCreation=force,
        )

    # Control: the same unforced confirmation succeeds for an email no user holds.
    twin_email = f"success+{ctx.unique_name('free')}@simulator.amazonses.com"
    twin = ctx.unique_name("sim2real-alias-twin-")
    confirm(twin, sign_up(twin, twin_email), False)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=twin)["UserStatus"]
    assert status == "CONFIRMED", f"an unforced confirmation with an unclaimed email left {status!r}"
    holder = idp.admin_get_user(UserPoolId=pool_id, Username=twin_email)["Username"]
    assert holder == twin, "an unforced confirmation did not make the unclaimed email an alias"

    newcomer = ctx.unique_name("sim2real-alias-new-")
    code = sign_up(newcomer, email)

    refused = _refusal(lambda: confirm(newcomer, code, False))
    assert refused == ("AliasExistsException", _ALIAS_TAKEN), (
        f"confirming with the real code while the email is another user's verified alias "
        f"answered {refused!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=newcomer)["UserStatus"]
    assert status == "UNCONFIRMED", f"the refused confirmation left the user {status!r}"
    holder = idp.admin_get_user(UserPoolId=pool_id, Username=email)["Username"]
    assert holder == owner, "after the refusal the email alias no longer signs in as its owner"
    kept = _attrs(idp, pool_id, owner)
    assert (kept.get("email"), kept.get("email_verified")) == (email, "true"), (
        f"after the refusal the owner's email_verified is {kept.get('email_verified')!r} and its "
        f"email {'is unchanged' if kept.get('email') == email else 'changed'}"
    )
    pending = _attrs(idp, pool_id, newcomer)
    assert pending.get("email") == email and pending.get("email_verified") != "true", (
        f"after the refusal the new user's email_verified is {pending.get('email_verified')!r} and "
        f"its email {'is unchanged' if pending.get('email') == email else 'changed'}"
    )

    # The refused attempt spends the code: even a forced retry with it is refused.
    spent = _refusal(lambda: confirm(newcomer, code, True))
    assert spent == ("ExpiredCodeException", _CODE_SPENT), (
        f"reusing the code an alias refusal consumed answered {spent!r}"
    )

    idp.resend_confirmation_code(ClientId=client_id, Username=newcomer)
    fresh = _code_for(ctx, sqs, kms, queue_url, newcomer, "CustomEmailSender_ResendCode")
    confirm(newcomer, fresh, True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=newcomer)["UserStatus"]
    assert status == "CONFIRMED", f"a forced confirmation left the user {status!r}"
    holder = idp.admin_get_user(UserPoolId=pool_id, Username=email)["Username"]
    assert holder == newcomer, "a forced confirmation did not move the email alias to the new user"
    owner_attrs = _attrs(idp, pool_id, owner)
    assert owner_attrs.get("email_verified") == "false", (
        f"the previous holder's email_verified is {owner_attrs.get('email_verified')!r} after the move"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
