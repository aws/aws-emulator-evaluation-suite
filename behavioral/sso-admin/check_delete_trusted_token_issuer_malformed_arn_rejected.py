"""delete-trusted-token-issuer-malformed-arn-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-trusted-token-issuer-malformed-arn-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]


def _refused(call):
    """The (code, message) AWS answers with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _until(read, want, what):
    """Re-read up to ten times, a second apart, until ``read()`` equals ``want``; a list can trail a write."""
    seen = None
    for attempt in range(10):
        seen = read()
        if seen == want:
            return
        if attempt < 9:
            time.sleep(1)
    raise AssertionError(f"{what}: expected {want!r}, last read {seen!r}")


def _own_instance(ctx, sso):
    """Create this check's account instance, register its removal, and return it once ACTIVE."""
    arn = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-"),
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["InstanceArn"]
    ctx.on_cleanup(lambda held=arn: _drop_instance(ctx, sso, held))
    assert re.fullmatch(r"arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}", arn), (
        f"CreateInstance answered an ARN of unexpected form: {arn!r}"
    )
    left = ctx.time_left()
    left = 300.0 if left is None else left
    stop = time.monotonic() + max(30.0, min(240.0, left - 90.0))
    state = None
    while time.monotonic() < stop:
        state = sso.describe_instance(InstanceArn=arn).get("Status")
        if state == "ACTIVE":
            return arn
        if state in ("CREATE_FAILED", "DELETE_IN_PROGRESS"):
            raise AssertionError(f"the new instance reached {state!r}, not ACTIVE")
        time.sleep(2)
    raise AssertionError(f"the new instance never became ACTIVE; last status {state!r}")


def _drop_instance(ctx, sso, arn):
    """Delete the instance, then wait until ListInstances stops returning it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    left = ctx.time_left()
    left = 120.0 if left is None else left
    stop = time.monotonic() + max(20.0, left - 5.0)
    while True:
        still = [
            i.get("Status")
            for page in sso.get_paginator("list_instances").paginate()
            for i in page.get("Instances", [])
            if i.get("InstanceArn") == arn
        ]
        if not still:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"the deleted instance still lists with status {still!r}")
        time.sleep(2)


def _issuer_config(url):
    return {
        "OidcJwtConfiguration": {
            "IssuerUrl": url,
            "ClaimAttributePath": "preferred_username",
            "IdentityStoreAttributePath": "userName",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY",
        }
    }


def _gone_issuer(sso, arn):
    """A teardown that deletes the issuer; only its not-found answer counts as already gone."""
    try:
        sso.delete_trusted_token_issuer(TrustedTokenIssuerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """DeleteTrustedTokenIssuer refuses an ARN whose issuer segment breaks its pattern and the issuer
    survives; the well-formed ARN of the same issuer then deletes it, and it no longer describes.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_DeleteTrustedTokenIssuer.html
    """
    sso = ctx.client("sso-admin")
    instance = _own_instance(ctx, sso)
    name = ctx.unique_name("sim2real-tti-del-")
    issuer = sso.create_trusted_token_issuer(
        InstanceArn=instance,
        Name=name,
        TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration=_issuer_config("https://example.org/issuer"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TrustedTokenIssuerArn"]
    ctx.on_cleanup(lambda held=issuer: _gone_issuer(sso, held))
    instance_id = instance.rsplit("/", 1)[1]
    assert re.fullmatch(
        rf"arn:aws(-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:trustedTokenIssuer/{re.escape(instance_id)}"
        r"/tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        issuer,
    ), f"CreateTrustedTokenIssuer answered an ARN of unexpected form: {issuer!r}"

    # The same ARN with the issuer id's tti- prefix replaced: off the pattern, nothing else changed.
    malformed = issuer.replace("/tti-", "/issuer-")
    got = _refused(lambda: sso.delete_trusted_token_issuer(TrustedTokenIssuerArn=malformed))
    assert got == (
        "ValidationException",
        "Value of input 'trustedTokenIssuerArn' failed to satisfy constraint: Member must satisfy regular "
        "expression pattern: arn:aws(-[a-z]{1,5}){0,3}:sso::\\d{12}:trustedTokenIssuer/(sso)?ins-"
        "[a-zA-Z0-9-.]{16}/tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
    ), f"DeleteTrustedTokenIssuer with an off-pattern ARN: {got!r}"

    kept = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=issuer)
    assert kept["Name"] == name, f"the issuer after the refused delete: {kept!r}"

    sso.delete_trusted_token_issuer(TrustedTokenIssuerArn=issuer)

    def describe_after_delete():
        try:
            answer = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=issuer)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        return "still described", answer.get("Name")

    _until(
        describe_after_delete,
        ("ResourceNotFoundException", f"Could not find TrustedTokenIssuer with arn {issuer}."),
        "DescribeTrustedTokenIssuer after the delete",
    )

    def listed():
        return [
            t["TrustedTokenIssuerArn"]
            for page in sso.get_paginator("list_trusted_token_issuers").paginate(InstanceArn=instance)
            for t in page.get("TrustedTokenIssuers", [])
        ]

    _until(listed, [], "ListTrustedTokenIssuers after the only issuer is deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
