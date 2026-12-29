"""create-trusted-token-issuer-type-outside-enum-rejected."""
from __future__ import annotations

import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trusted-token-issuer-type-outside-enum-rejected"
GROUP = "validation-rejected"
SERVICES = ["sso-admin"]

_INSTANCE_ARN = re.compile(r"arn:aws(?:-[a-z]{1,5}){0,3}:sso:::instance/((?:sso)?ins-[a-zA-Z0-9-.]{16})")

_ENUM_REFUSED = (
    "Value of input 'trustedTokenIssuerType' failed to satisfy constraint: "
    "Member must satisfy enum value set: [OIDC_JWT]"
)


def _issuers(sso, instance_arn: str) -> dict:
    """Issuer name to ARN, over every page of the instance's list."""
    found, token = {}, None
    while True:
        kwargs = {"InstanceArn": instance_arn, **({"NextToken": token} if token else {})}
        page = sso.list_trusted_token_issuers(**kwargs)
        found.update({t.get("Name"): t["TrustedTokenIssuerArn"] for t in page.get("TrustedTokenIssuers", [])})
        token = page.get("NextToken")
        if not token:
            return found


def _drop_issuers_named(sso, instance_arn: str, name: str) -> None:
    arn = _issuers(sso, instance_arn).get(name)
    if arn:
        _drop_issuer(sso, arn)


def _listed_instance_arns(sso) -> set:
    arns, token = set(), None
    while True:
        page = sso.list_instances(**({"NextToken": token} if token else {}))
        arns.update(i["InstanceArn"] for i in page.get("Instances", []))
        token = page.get("NextToken")
        if not token:
            return arns


def _drop_instance(sso, arn: str) -> None:
    """Delete the instance, then wait until the account no longer lists it."""
    try:
        sso.delete_instance(InstanceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    pause = 1.0
    for _ in range(10):
        if arn not in _listed_instance_arns(sso):
            return
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("the deleted Identity Center instance is still listed after the delete")


def _fresh_instance(ctx, sso, label: str) -> str:
    """A new account instance owned by this check, ACTIVE, removed when the check ends."""
    name = ctx.unique_name(f"sim2real-{label}-")
    pause = 2.0
    for attempt in range(10):
        try:
            arn = sso.create_instance(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["InstanceArn"]
            break
        except ClientError as exc:
            # A previous instance's service-linked role may still be deleting; the create is refused.
            left = ctx.time_left()
            out_of_time = left is not None and left < pause + 150.0
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9 or out_of_time:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    ctx.on_cleanup(lambda a=arn: _drop_instance(sso, a))
    assert _INSTANCE_ARN.fullmatch(arn), f"CreateInstance returned an InstanceArn off its pattern ({len(arn)} characters)"
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 90.0)))
    status = None
    while time.monotonic() < deadline:
        status = sso.describe_instance(InstanceArn=arn)["Status"]
        if status == "ACTIVE":
            return arn
        assert status == "CREATE_IN_PROGRESS", f"new instance reached status {status!r}"
        time.sleep(2)
    raise AssertionError(f"new instance never became ACTIVE; last status {status!r}")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control", "resource:account-singleton:identity-center-instance")
def run(ctx) -> None:
    """CreateTrustedTokenIssuer refuses a TrustedTokenIssuerType outside its one allowed value with
    ValidationException listing [OIDC_JWT] and creates nothing; the same request with OIDC_JWT succeeds.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_CreateTrustedTokenIssuer.html
    """
    sso = ctx.client("sso-admin", config=Config(parameter_validation=False))
    instance_arn = _fresh_instance(ctx, sso, "ttienum")
    name = ctx.unique_name("sim2real-tti-")
    configuration = {
        "OidcJwtConfiguration": {
            "IssuerUrl": "https://example.com/token-issuer",
            "ClaimAttributePath": "email",
            "IdentityStoreAttributePath": "emails.value",
            "JwksRetrievalOption": "OPEN_ID_DISCOVERY",
        }
    }

    def create(issuer_type):
        return sso.create_trusted_token_issuer(
            InstanceArn=instance_arn, Name=name, TrustedTokenIssuerType=issuer_type,
            TrustedTokenIssuerConfiguration=configuration,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Registered before the refused create, so a wrongly accepted issuer is removed by name.
    ctx.on_cleanup(lambda: _drop_issuers_named(sso, instance_arn, name))
    got = _refusal(lambda: create("SAML"))
    assert got == ("ValidationException", _ENUM_REFUSED), f"TrustedTokenIssuerType 'SAML': {got!r}"
    assert name not in _issuers(sso, instance_arn), "the refused issuer is listed on the instance"

    issuer_arn = create("OIDC_JWT")["TrustedTokenIssuerArn"]
    ctx.on_cleanup(lambda a=issuer_arn: _drop_issuer(sso, a))
    instance_id = _INSTANCE_ARN.fullmatch(instance_arn).group(1)
    issuer_shape = re.compile(
        rf"arn:aws(?:-[a-z]{{1,5}}){{0,3}}:sso::{ctx.account}:trustedTokenIssuer/{re.escape(instance_id)}"
        r"/tti-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}"
    )
    assert issuer_shape.fullmatch(issuer_arn), (
        f"TrustedTokenIssuerArn is not this account's issuer under the instance ({len(issuer_arn)} characters)"
    )
    described = sso.describe_trusted_token_issuer(TrustedTokenIssuerArn=issuer_arn)
    assert (described.get("Name"), described.get("TrustedTokenIssuerType")) == (name, "OIDC_JWT"), (
        f"described issuer: {(described.get('Name'), described.get('TrustedTokenIssuerType'))!r}"
    )

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90.0)))
    while name not in _issuers(sso, instance_arn):
        assert time.monotonic() < deadline, "the accepted issuer never appeared in the instance's list"
        time.sleep(2)
    assert _issuers(sso, instance_arn)[name] == issuer_arn, "the instance lists the issuer's name under another ARN"


def _drop_issuer(sso, arn: str) -> None:
    try:
        sso.delete_trusted_token_issuer(TrustedTokenIssuerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
