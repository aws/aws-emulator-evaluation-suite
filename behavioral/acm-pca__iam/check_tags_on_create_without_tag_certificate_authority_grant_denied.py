"""tags-on-create-without-tag-certificate-authority-grant-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tags-on-create-without-tag-certificate-authority-grant-denied"
GROUP = "permissions"
SERVICES = ["acm-pca", "iam"]

_POLICY_NAME = "create-private-ca"
_NOT_YET = frozenset({
    "InvalidClientTokenId", "UnrecognizedClientException", "InvalidSignatureException",
    "AccessDeniedException",
})
_KEY_NOT_YET = _NOT_YET - {"AccessDeniedException"}
_DELETE_BUDGET_S = 25.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, *, attempts: int = 10):
    """(code, message) of the error ``fn`` raises once IAM honours the new key; a success raises."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _KEY_NOT_YET or attempt == attempts - 1:
                return code, exc.response["Error"]["Message"]
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _after_grant_settles(call, *, attempts: int = 10):
    """Run ``call`` until IAM honours the new key and grant, backing off from 1 s."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _policy(actions: list) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


def _principal(ctx, iam, actions: list):
    """An IAM user allowed only ``actions`` inline, its name and the credentials it signs with."""
    name = ctx.unique_name("sim2real-xsvc-pca-")[:64]
    arn = iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(UserName=name, PolicyName=_POLICY_NAME, PolicyDocument=_policy(actions))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"
    ))
    return name, arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


def _cas_named(pca, common_name: str) -> list:
    """ARNs of every CA in the account whose subject CommonName is ``common_name``."""
    found = []
    for page in pca.get_paginator("list_certificate_authorities").paginate():
        for ca in page["CertificateAuthorities"]:
            subject = ca.get("CertificateAuthorityConfiguration", {}).get("Subject", {})
            if subject.get("CommonName") == common_name:
                found.append(ca["Arn"])
    return found


def _retire(pca, ca_arn: str) -> None:
    """Delete a pending CA with the shortest restore window and wait until it reads DELETED."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = None
    # A CA accepts the delete only once it has left CREATING.
    while time.monotonic() < deadline:
        status = pca.describe_certificate_authority(
            CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]
        if status != "CREATING":
            break
        time.sleep(2)
    if status == "DELETED":
        return
    pca.delete_certificate_authority(CertificateAuthorityArn=ca_arn, PermanentDeletionTimeInDays=7)
    while time.monotonic() < deadline:
        status = pca.describe_certificate_authority(
            CertificateAuthorityArn=ca_arn)["CertificateAuthority"]["Status"]
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"a private CA still reads {status!r} {_DELETE_BUDGET_S}s after its delete")


def _retire_named(pca, common_name: str):
    """Cleanup for every CA this check created under ``common_name``, however the create ended."""

    def run() -> None:
        for arn in _cas_named(pca, common_name):
            _retire(pca, arn)

    return run


def _request(common_name: str, with_tags: bool) -> dict:
    body = {
        "CertificateAuthorityConfiguration": {
            "KeyAlgorithm": "EC_prime256v1",
            "SigningAlgorithm": "SHA256WITHECDSA",
            "Subject": {"CommonName": common_name},
        },
        "CertificateAuthorityType": "ROOT",
        "UsageMode": "SHORT_LIVED_CERTIFICATE",
    }
    if with_tags:
        body["Tags"] = [{"Key": "sim2real", "Value": CHECK}]
    return body


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user allowed only acm-pca:CreateCertificateAuthority creates an untagged CA but is
    denied when the same create carries Tags, creating nothing; a user whose inline policy also
    allows acm-pca:TagCertificateAuthority makes that tagged create, and the tag reads back."""
    pca = ctx.client("acm-pca")
    iam = ctx.client("iam")

    plain_cn = ctx.unique_name("sim2real-xsvc-plain-")[:64]
    tagged_cn = ctx.unique_name("sim2real-xsvc-tagged-")[:64]
    ctx.on_cleanup(_retire_named(pca, plain_cn))
    ctx.on_cleanup(_retire_named(pca, tagged_cn))

    _, _, creds = _principal(ctx, iam, ["acm-pca:CreateCertificateAuthority"])
    _, _, twin_creds = _principal(
        ctx, iam, ["acm-pca:CreateCertificateAuthority", "acm-pca:TagCertificateAuthority"]
    )
    as_user = ctx.client("acm-pca", creds=creds)
    as_twin = ctx.client("acm-pca", creds=twin_creds)

    plain_arn = _after_grant_settles(
        lambda: as_user.create_certificate_authority(**_request(plain_cn, False))
    )["CertificateAuthorityArn"]
    plain_tags = pca.list_tags(CertificateAuthorityArn=plain_arn)["Tags"]
    assert plain_tags == [], f"a CA created without Tags carries {plain_tags!r}"
    # Tagged afterwards by the owner, so a CA a failed teardown leaves is still findable.
    pca.tag_certificate_authority(
        CertificateAuthorityArn=plain_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )

    got = _refusal(lambda: as_user.create_certificate_authority(**_request(tagged_cn, True)))
    tag_action = "acm-pca:TagCertificateAuthority"
    code, message = got
    assert code == "AccessDeniedException", (
        f"the tagged create answered {code!r}, expected AccessDeniedException"
    )
    tail = (
        ":certificate-authority/* because no identity-based policy allows the "
        f"{tag_action} action"
    )
    assert message.startswith("User: ") and message.endswith(tail), (
        f"the tagged create was refused with {message!r}, "
        f"expected 'User: <caller>' through {tail!r}"
    )
    assert f"is not authorized to perform: {tag_action} on resource: " in message, (
        "the tagged create was refused with a message "
        f"not naming {tag_action}: {message!r}"
    )
    assert _cas_named(pca, tagged_cn) == [], "the denied tagged create still left a CA behind"

    tagged_arn = _after_grant_settles(
        lambda: as_twin.create_certificate_authority(**_request(tagged_cn, True))
    )["CertificateAuthorityArn"]
    tagged = pca.list_tags(CertificateAuthorityArn=tagged_arn)["Tags"]
    assert tagged == [{"Key": "sim2real", "Value": CHECK}], (
        f"the tagged create by a user also allowed {tag_action} left tags {tagged!r}"
    )
    named = _cas_named(pca, tagged_cn)
    assert named == [tagged_arn], (
        f"after the allowed tagged create, {len(named)} CA(s) carry its name, expected exactly it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
