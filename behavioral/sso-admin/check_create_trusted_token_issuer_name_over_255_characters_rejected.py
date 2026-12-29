"""create-trusted-token-issuer-name-over-255-characters-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trusted-token-issuer-name-over-255-characters-rejected"
GROUP = "validation"
SERVICES = ["sso-admin"]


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
    """CreateTrustedTokenIssuer refuses a 256-character Name and creates nothing, while a 255-character
    Name is accepted and reads back unchanged.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateTrustedTokenIssuer.html
    """
    sso = ctx.client("sso-admin")
    instance = _own_instance(ctx, sso)
    stem = ctx.unique_name("sim2real-tti-len-")
    at_limit = stem + "n" * (255 - len(stem))
    over_limit = at_limit + "n"
    assert len(at_limit) == 255 and len(over_limit) == 256, (len(at_limit), len(over_limit))

    def create(name):
        return sso.create_trusted_token_issuer(
            InstanceArn=instance,
            Name=name,
            TrustedTokenIssuerType="OIDC_JWT",
            TrustedTokenIssuerConfiguration=_issuer_config("https://example.org/issuer"),
        )

    try:
        stray = create(over_limit)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda held=stray["TrustedTokenIssuerArn"]: _gone_issuer(sso, held))
        raise AssertionError(f"a 256-character Name was accepted: {stray!r}")
    assert got == (
        "ValidationException",
        "Value of input 'name' failed to satisfy constraint: Member must have length less than or equal to 255",
    ), f"CreateTrustedTokenIssuer with a 256-character Name: {got!r}"

    def names():
        return [
            t.get("Name")
            for page in sso.get_paginator("list_trusted_token_issuers").paginate(InstanceArn=instance)
            for t in page.get("TrustedTokenIssuers", [])
        ]

    assert names() == [], f"the refused create left issuers on the new instance: {names()!r}"

    issuer = create(at_limit)["TrustedTokenIssuerArn"]
    ctx.on_cleanup(lambda held=issuer: _gone_issuer(sso, held))
    assert re.fullmatch(
        rf"arn:aws(-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:trustedTokenIssuer/(sso)?ins-[a-zA-Z0-9-.]{{16}}"
        r"/tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        issuer,
    ), f"CreateTrustedTokenIssuer answered an ARN of unexpected form: {issuer!r}"
    described = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=issuer)
    assert described["Name"] == at_limit, f"the 255-character Name read back as {described['Name']!r}"
    _until(names, [at_limit], "ListTrustedTokenIssuers on the new instance")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
