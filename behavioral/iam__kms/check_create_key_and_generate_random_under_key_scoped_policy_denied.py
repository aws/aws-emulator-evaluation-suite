"""create-key-and-generate-random-under-key-scoped-policy-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-key-and-generate-random-under-key-scoped-policy-denied"
GROUP = "auth_enforcement"
SERVICES = ["iam", "kms"]

_POLICY_NAME = "key-creation"
_RANDOM_BYTES = 32
_KEY_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _key_shape(meta, partition: str, ctx) -> None:
    """A new key's KeyId is a UUID and its Arn is this account's and Region's key with that id."""
    key_id, arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_KEY_UUID, key_id), f"CreateKey returned KeyId shaped {key_id!r}"
    expected = (rf"arn:{re.escape(partition)}:kms:{re.escape(ctx.region)}:{ctx.account}"
                rf":key/{re.escape(key_id)}")
    assert re.fullmatch(expected, arn), f"CreateKey returned Arn shaped {arn!r}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_key(kms, key_id: str) -> None:
    """Schedule ``key_id`` for deletion; a key already pending deletion is confirmed by a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code != "KMSInvalidStateException":
            raise
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


def _document(create_resource, key_arns: str) -> str:
    """The user's identity policy: CreateKey and GenerateRandom on ``create_resource``,
    DescribeKey on the account's key ARNs in the Region."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["kms:CreateKey", "kms:GenerateRandom"],
             "Resource": create_resource},
            {"Effect": "Allow", "Action": "kms:DescribeKey", "Resource": key_arns},
        ],
    })


def _refusal(fn, on_success):
    """``(code, message)`` of the error ``fn`` raises; a success is undone and raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _auth_id(message: str) -> str:
    """The authorization id that ends a denial message; it varies per request."""
    auth_id = message.rsplit(": ", 1)[-1]
    assert re.fullmatch(r"[0-9a-z]{16,64}", auth_id), f"authorization id shaped {auth_id!r}"
    return auth_id


def _until_admitted(fn, retry_codes, ctx):
    """``fn()`` once a new credential, policy or key is visible; bounded retries."""
    delay, last = 1.0, None
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last not in retry_codes:
                raise
        left = ctx.time_left()
        if left is not None and left < 60:
            break
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the call was still refused after bounded retries; last code {last!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An identity policy that names key ARNs does not authorize CreateKey or GenerateRandom,
    which use no key; the same statement with Resource "*" does.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/cmks-in-iam-policies.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/customer-managed-policies.html
    """
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    user_name = ctx.unique_name("sim2real-xsvc-kmscreate-")

    user = iam.create_user(UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user_name), "NoSuchEntity"))
    user_arn = user["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:user/{re.escape(user_name)}",
                        user_arn), f"CreateUser returned ARN {user_arn!r}"
    partition = user_arn.split(":")[1]
    key_arns = f"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/*"

    # A key this user may describe: its read is the barrier that the policy is in force.
    probe = kms.create_key(
        Description=f"{user_name}-probe", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    ctx.on_cleanup(lambda k=probe["KeyId"]: _retire_key(kms, k))
    _key_shape(probe, partition, ctx)

    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY_NAME,
                        PolicyDocument=_document(key_arns, key_arns))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=user_name, PolicyName=_POLICY_NAME),
        "NoSuchEntity"))

    access = iam.create_access_key(UserName=user_name)["AccessKey"]
    ctx.on_cleanup(_teardown(
        lambda a=access["AccessKeyId"]: iam.delete_access_key(UserName=user_name, AccessKeyId=a),
        "NoSuchEntity"))
    assert re.fullmatch(r"[A-Z0-9]{16,128}", access["AccessKeyId"]), (
        f"CreateAccessKey returned an AccessKeyId of length {len(access['AccessKeyId'])} "
        "outside [A-Z0-9]{16,128}")
    assert isinstance(access["SecretAccessKey"], str) and access["SecretAccessKey"], (
        "CreateAccessKey returned an empty or non-string SecretAccessKey")
    as_user = ctx.client("kms", creds={
        "aws_access_key_id": access["AccessKeyId"],
        "aws_secret_access_key": access["SecretAccessKey"],
    })

    seen = _until_admitted(lambda: as_user.describe_key(KeyId=probe["Arn"]),
                           ("UnrecognizedClientException", "AccessDeniedException"), ctx)
    assert seen["KeyMetadata"]["Arn"] == probe["Arn"], (
        f"the user's DescribeKey answered for {seen['KeyMetadata']['Arn']!r}, not the probe key"
    )

    description = f"{user_name}-own"
    # The denial links to the Region's IAM console page for the request's authorization id.
    console = (f"https://{ctx.region}.console.aws.amazon.com/iam/home?region={ctx.region}"
               f"#/authorization-details/")

    def _undo_key(result):
        _retire_key(kms, result["KeyMetadata"]["KeyId"])

    denied_create = _refusal(lambda: as_user.create_key(Description=description), _undo_key)
    create_id = _auth_id(denied_create[1])
    assert denied_create == (
        "AccessDeniedException",
        f"User: {user_arn} is not authorized to perform: kms:CreateKey on resource: * because "
        f"no identity-based policy allows the kms:CreateKey action. Go to {console}"
        f"{create_id} for complete details, or call the GetRequestAuthorizationDetails API "
        f"with the following authorization id: {create_id}",
    ), f"CreateKey under a key-ARN-scoped policy answered {denied_create!r}"

    denied_random = _refusal(
        lambda: as_user.generate_random(NumberOfBytes=_RANDOM_BYTES), lambda _r: None)
    random_id = _auth_id(denied_random[1])
    assert denied_random == (
        "AccessDeniedException",
        f"User: {user_arn} is not authorized to perform: kms:GenerateRandom on resource: * "
        f"because no identity-based policy allows the kms:GenerateRandom action. Go to {console}"
        f"{random_id} for complete details, or call the GetRequestAuthorizationDetails API "
        f"with the following authorization id: {random_id}",
    ), f"GenerateRandom under a key-ARN-scoped policy answered {denied_random!r}"

    # Only the CreateKey/GenerateRandom Resource changes, from the key ARNs to "*".
    iam.put_user_policy(UserName=user_name, PolicyName=_POLICY_NAME,
                        PolicyDocument=_document("*", key_arns))

    created = _until_admitted(lambda: as_user.create_key(Description=description),
                              ("AccessDeniedException",), ctx)["KeyMetadata"]
    ctx.on_cleanup(lambda k=created["KeyId"]: _retire_key(kms, k))
    kms.tag_resource(KeyId=created["KeyId"], Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])
    _key_shape(created, partition, ctx)

    stored = _until_admitted(lambda: kms.describe_key(KeyId=created["KeyId"]),
                             ("NotFoundException",), ctx)["KeyMetadata"]
    observed = (stored["Arn"], stored["Description"], stored["KeyManager"], stored["KeyState"])
    assert observed == (created["Arn"], description, "CUSTOMER", "Enabled"), (
        f"the account's read of the user's new key returned {observed!r}"
    )
    own = _until_admitted(lambda: as_user.describe_key(KeyId=created["Arn"]),
                          ("NotFoundException",), ctx)["KeyMetadata"]
    assert own["KeyId"] == created["KeyId"], (
        f"the user's DescribeKey of its new key answered {own['KeyId']!r}"
    )

    random = _until_admitted(lambda: as_user.generate_random(NumberOfBytes=_RANDOM_BYTES),
                             ("AccessDeniedException",), ctx)
    assert len(random["Plaintext"]) == _RANDOM_BYTES, (
        f"GenerateRandom returned {len(random['Plaintext'])} bytes, asked for {_RANDOM_BYTES}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
