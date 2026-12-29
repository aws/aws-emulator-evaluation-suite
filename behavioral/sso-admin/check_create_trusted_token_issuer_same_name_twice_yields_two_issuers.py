"""create-trusted-token-issuer-same-name-twice-yields-two-issuers."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trusted-token-issuer-same-name-twice-yields-two-issuers"
GROUP = "state"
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
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """Trusted token issuer names are not unique on an instance: a second create under the same Name
    makes a second issuer with its own ARN, and each keeps its own IssuerUrl.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateTrustedTokenIssuer.html
    """
    sso = ctx.client("sso-admin")
    instance = _own_instance(ctx, sso)
    name = ctx.unique_name("sim2real-tti-twice-")
    shape = (
        rf"arn:aws(-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:trustedTokenIssuer/(sso)?ins-[a-zA-Z0-9-.]{{16}}"
        r"/tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
    )
    made = {}
    for url in ("https://example.org/issuer", "https://example.net/issuer"):
        arn = sso.create_trusted_token_issuer(
            InstanceArn=instance,
            Name=name,
            TrustedTokenIssuerType="OIDC_JWT",
            TrustedTokenIssuerConfiguration=_issuer_config(url),
            ClientToken=str(uuid.uuid4()),
        )["TrustedTokenIssuerArn"]
        ctx.on_cleanup(lambda held=arn: _gone_issuer(sso, held))
        assert re.fullmatch(shape, arn), f"CreateTrustedTokenIssuer answered an ARN of unexpected form: {arn!r}"
        made[arn] = url
    assert len(made) == 2, f"two creates under one Name answered the same ARN: {sorted(made)!r}"

    for arn, url in made.items():
        described = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=arn)
        got = (described["Name"], described["TrustedTokenIssuerConfiguration"]["OidcJwtConfiguration"]["IssuerUrl"])
        assert got == (name, url), f"issuer {arn!r} reads back {got!r}, expected {(name, url)!r}"

    def listed():
        return sorted(
            (t.get("TrustedTokenIssuerArn"), t.get("Name"))
            for page in sso.get_paginator("list_trusted_token_issuers").paginate(InstanceArn=instance)
            for t in page.get("TrustedTokenIssuers", [])
        )

    _until(listed, sorted((arn, name) for arn in made), "ListTrustedTokenIssuers on the instance")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
