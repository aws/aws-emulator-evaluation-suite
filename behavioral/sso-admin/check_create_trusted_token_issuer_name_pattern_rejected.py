"""create-trusted-token-issuer-name-pattern-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trusted-token-issuer-name-pattern-rejected"
GROUP = "input-validation"
SERVICES = ["sso-admin"]

_NAME_PATTERN = "[\\w+=,.@-]+"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {out!r}")


def _instance_status(sso, arn):
    """The listed status of instance ``arn``, or None once it is no longer listed."""
    for page in sso.get_paginator("list_instances").paginate():
        for inst in page.get("Instances", []):
            if inst["InstanceArn"] == arn:
                return inst.get("Status")
    return None


def _drop_instance(sso, arn):
    """Delete the check's instance and wait until it is no longer listed, so another can be made."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while (status := _instance_status(sso, arn)) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still present after its delete, status {status!r}")
        time.sleep(2)


def _new_instance(ctx, sso):
    """An Identity Center account instance of this check's own, ACTIVE, deleted at cleanup."""
    name = ctx.unique_name("sim2real-idc-")
    for attempt in range(7):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A prior instance's service-linked role may still be deleting; AWS asks to retry.
            err = exc.response["Error"]
            left = ctx.time_left()
            if err["Code"] != "ConflictException" or "Service-linked role" not in err.get("Message", "") \
                    or attempt == 6 or (left is not None and left < 120):
                raise
        time.sleep(5 + 5 * attempt)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert re.fullmatch(r"arn:aws:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}", arn), (
        f"CreateInstance returned an InstanceArn not of the documented form ({len(arn)} characters)"
    )
    left = ctx.time_left()
    cap = 150.0 if left is None else max(5.0, min(150.0, left - 60))
    deadline = time.monotonic() + cap
    while (status := _instance_status(sso, arn)) != "ACTIVE":
        assert status in ("CREATE_IN_PROGRESS", None), f"new instance reached status {status!r}"
        if time.monotonic() > deadline:
            raise AssertionError(f"new instance not ACTIVE within {cap}s, status {status!r}")
        time.sleep(2)
    return arn


def _delete_issuer(sso, arn):
    try:
        sso.delete_trusted_token_issuer(TrustedTokenIssuerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_issuer_named(sso, instance_arn, name):
    """Delete any issuer called ``name``: one a refused create should never have made."""
    pages = sso.get_paginator("list_trusted_token_issuers").paginate(InstanceArn=instance_arn)
    for arn in [t["TrustedTokenIssuerArn"] for page in pages for t in page.get("TrustedTokenIssuers", []) if t.get("Name") == name]:
        _delete_issuer(sso, arn)


def _read_back(fn):
    """``fn()`` once the just-created resource is readable, retrying only its not-found code."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
        time.sleep(min(2.0, 0.5 * 2 ** attempt))


def _issuer_names(sso, instance_arn):
    pages = sso.get_paginator("list_trusted_token_issuers").paginate(InstanceArn=instance_arn)
    return {t.get("Name") for page in pages for t in page.get("TrustedTokenIssuers", [])}


def _oidc(path):
    return {
        "OidcJwtConfiguration": {
            "IssuerUrl": f"https://example.com/{path}",
            "ClaimAttributePath": "email",
            "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY",
        }
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateTrustedTokenIssuer refuses a Name holding a space, outside its character set, with a
    pattern ValidationException and creates nothing, while the name with `-` in place of the space
    is accepted and described under that name."""
    sso = ctx.client("sso-admin")
    instance_arn = _new_instance(ctx, sso)

    base = ctx.unique_name("sim2real-tti-")
    refused = f"{base} issuer"
    ctx.on_cleanup(lambda: _delete_issuer_named(sso, instance_arn, refused))
    code, msg = _refusal(
        lambda: sso.create_trusted_token_issuer(
            InstanceArn=instance_arn,
            Name=refused,
            TrustedTokenIssuerType="OIDC_JWT",
            TrustedTokenIssuerConfiguration=_oidc("refused"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
    )
    assert code == "ValidationException", f"an issuer name with a space gave {code!r}: {msg!r}"
    expected = (
        "Value of input 'name' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_NAME_PATTERN}"
    )
    assert msg == expected, f"refusal message was {msg!r}, expected {expected!r}"

    accepted = f"{base}-issuer"
    tti_arn = sso.create_trusted_token_issuer(
        InstanceArn=instance_arn,
        Name=accepted,
        TrustedTokenIssuerType="OIDC_JWT",
        TrustedTokenIssuerConfiguration=_oidc("accepted"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TrustedTokenIssuerArn"]
    ctx.on_cleanup(lambda a=tti_arn: _delete_issuer(sso, a))
    instance_id = instance_arn.rsplit("/", 1)[-1]
    assert re.fullmatch(
        rf"arn:aws:sso::{ctx.account}:trustedTokenIssuer/{re.escape(instance_id)}/"
        r"tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        tti_arn,
    ), f"CreateTrustedTokenIssuer returned an ARN not of the documented form ({len(tti_arn)} characters)"

    described = _read_back(lambda: sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=tti_arn))
    assert described.get("Name") == accepted, f"the accepted issuer described as {described.get('Name')!r}"

    deadline = time.monotonic() + 60
    while accepted not in (names := _issuer_names(sso, instance_arn)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the accepted issuer never listed; names were {sorted(names)!r}")
        time.sleep(2)
    assert refused not in names, "the refused CreateTrustedTokenIssuer left an issuer behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
