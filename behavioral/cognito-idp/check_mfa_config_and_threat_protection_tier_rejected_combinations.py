"""mfa-config-and-threat-protection-tier-rejected-combinations."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mfa-config-and-threat-protection-tier-rejected-combinations"
GROUP = "mfa-configuration"
SERVICES = ["cognito-idp"]

_GOOD_RP = {"RelyingPartyId": "example.com", "UserVerification": "preferred"}
_BAD_RP = {"RelyingPartyId": "https://example.com/path", "UserVerification": "preferred"}
_TOTP_ON = {"Enabled": True}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mfa(c, pool_id: str) -> dict:
    got = c.get_user_pool_mfa_config(UserPoolId=pool_id)
    got.pop("ResponseMetadata", None)
    return got


def _delete_pool(ctx, c, pool_id: str) -> None:
    """Delete the pool and poll DescribeUserPool until it reads not found."""
    c.delete_user_pool(UserPoolId=pool_id)
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 900.0) - 30.0))
    while True:
        try:
            c.describe_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"pool still describes after its delete: {pool_id!r}")
        time.sleep(2)


def _pool_names(c) -> set[str]:
    names = set()
    for page in c.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.update(p["Name"] for p in page["UserPools"])
    return names


def _create_pool(ctx, c, id_shape, name: str, **kwargs) -> str:
    pool = c.create_user_pool(PoolName=name, UserPoolTags={"sim2real": CHECK}, **kwargs)["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(
        _teardown(lambda pid=pool_id: c.delete_user_pool(UserPoolId=pid), "ResourceNotFoundException")
    )
    assert id_shape.fullmatch(pool_id), f"user pool id has an unexpected shape: {pool_id!r}"
    return pool_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SetUserPoolMfaConfig refuses OFF with TOTP on, email MFA on COGNITO_DEFAULT email and a URL
    relying party, each leaving the MFA config as it was; Threat Protection is refused on ESSENTIALS
    but accepted with AUDIT and ENFORCED on LITE."""
    c = ctx.client("cognito-idp")
    id_shape = re.compile(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+")

    pool_id = _create_pool(
        ctx, c, id_shape, ctx.unique_name("sim2real-mfa-"),
        UserPoolTier="ESSENTIALS",
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
    )
    pool = c.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    assert pool["UserPoolTier"] == "ESSENTIALS", f"tier was {pool.get('UserPoolTier')!r}"
    sending = pool["EmailConfiguration"]["EmailSendingAccount"]
    assert sending == "COGNITO_DEFAULT", f"EmailSendingAccount was {sending!r}"

    # Positive control: a valid OPTIONAL configuration with TOTP and a bare-domain relying party.
    c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration=_TOTP_ON, WebAuthnConfiguration=_GOOD_RP,
    )
    baseline = _mfa(c, pool_id)
    assert baseline["MfaConfiguration"] == "OPTIONAL", f"baseline MFA config: {baseline!r}"
    assert baseline["SoftwareTokenMfaConfiguration"] == _TOTP_ON, f"baseline: {baseline!r}"
    assert baseline["WebAuthnConfiguration"]["RelyingPartyId"] == "example.com", (
        f"baseline: {baseline!r}"
    )

    got = _refusal(lambda: c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OFF", SoftwareTokenMfaConfiguration=_TOTP_ON,
    ))
    assert got == (
        "InvalidParameterException",
        "Invalid MFA configuration given, can't turn off MFA and configure an MFA together.",
    ), f"OFF with TOTP enabled: {got!r}"
    after = _mfa(c, pool_id)
    assert after == baseline, f"MFA config changed after a refused OFF: {after!r} vs {baseline!r}"

    got = _refusal(lambda: c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON", EmailMfaConfiguration={},
        SoftwareTokenMfaConfiguration=_TOTP_ON, WebAuthnConfiguration=_GOOD_RP,
    ))
    assert got == (
        "InvalidParameterException",
        "Cannot set EmailMfaConfiguration when user pool EmailConfiguration contains an "
        "EmailSendingAccount of COGNITO_DEFAULT. Update the value of EmailSendingAccount.",
    ), f"email MFA on COGNITO_DEFAULT: {got!r}"
    after = _mfa(c, pool_id)
    assert after == baseline, f"MFA config changed after a refused email MFA: {after!r}"

    got = _refusal(lambda: c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration=_TOTP_ON, WebAuthnConfiguration=_BAD_RP,
    ))
    assert got == ("InvalidParameterException", "RelyingPartyId contains invalid characters"), (
        f"URL relying party: {got!r}"
    )
    after = _mfa(c, pool_id)
    assert after == baseline, f"MFA config changed after a refused relying party: {after!r}"

    # Legal neighbour of the email refusal: ON with TOTP alone is accepted and reads back.
    c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="ON",
        SoftwareTokenMfaConfiguration=_TOTP_ON, WebAuthnConfiguration=_GOOD_RP,
    )
    after = _mfa(c, pool_id)
    assert after["MfaConfiguration"] == "ON", f"MFA config after ON with TOTP: {after!r}"
    assert "EmailMfaConfiguration" not in after, f"email MFA appeared: {after!r}"

    # Legal neighbour of the OFF refusal: OFF carrying no factor configuration is accepted.
    c.set_user_pool_mfa_config(
        UserPoolId=pool_id, MfaConfiguration="OFF",
    )
    after = _mfa(c, pool_id)
    assert after["MfaConfiguration"] == "OFF", f"MFA config after OFF without TOTP: {after!r}"
    assert after.get("SoftwareTokenMfaConfiguration", {}).get("Enabled") is not True, (
        f"TOTP still enabled after OFF: {after!r}"
    )
    _delete_pool(ctx, c, pool_id)

    # Threat Protection on ESSENTIALS is refused and creates no pool.
    refused_name = ctx.unique_name("sim2real-tp-ess-")

    def _create_refused():
        out = c.create_user_pool(
            PoolName=refused_name, UserPoolTags={"sim2real": CHECK}, UserPoolTier="ESSENTIALS",
            UserPoolAddOns={"AdvancedSecurityMode": "AUDIT"},
        )
        ctx.on_cleanup(_teardown(
            lambda pid=out["UserPool"]["Id"]: c.delete_user_pool(UserPoolId=pid),
            "ResourceNotFoundException",
        ))
        return out

    got = _refusal(_create_refused)
    assert got == (
        "FeatureUnavailableInTierException",
        "The following features need to be disabled for the ESSENTIALS pricing tier configured: "
        "Threat Protection",
    ), f"ESSENTIALS with AUDIT: {got!r}"
    assert refused_name not in _pool_names(c), f"a refused create left pool {refused_name!r}"

    for mode in ("ENFORCED", "AUDIT"):
        lite_id = _create_pool(
            ctx, c, id_shape, ctx.unique_name("sim2real-tp-lite-"),
            UserPoolTier="LITE", UserPoolAddOns={"AdvancedSecurityMode": mode},
        )
        pool = c.describe_user_pool(UserPoolId=lite_id)["UserPool"]
        assert pool["UserPoolTier"] == "LITE", f"LITE {mode} pool tier: {pool.get('UserPoolTier')!r}"
        add_ons = pool["UserPoolAddOns"]
        assert add_ons["AdvancedSecurityMode"] == mode, f"LITE {mode} pool add-ons: {add_ons!r}"
        _delete_pool(ctx, c, lite_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
