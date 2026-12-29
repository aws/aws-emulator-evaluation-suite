"""sign-in-policy-first-factors-without-password-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-in-policy-first-factors-without-password-rejected"
GROUP = "sign-in-policy"
SERVICES = ["cognito-idp"]

_POOL_ID = re.compile(r"[\w-]+_[0-9a-zA-Z]+")
_PASSKEY_ONLY = {"SignInPolicy": {"AllowedFirstAuthFactors": ["WEB_AUTHN"]}}
_PASSKEY_AND_PASSWORD = {"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "WEB_AUTHN"]}}
_PASSWORD_ONLY = {"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}}
_EXPECTED = ("InvalidParameterException",
             "Password should be configured as one of the allowed first auth factors.")
_PASSKEY_AND_CODE = {"SignInPolicy": {"AllowedFirstAuthFactors": ["EMAIL_OTP", "WEB_AUTHN"]}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _pools_named(idp, name: str) -> list[str]:
    found = []
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        found.extend(p["Id"] for p in page["UserPools"] if p["Name"] == name)
    return found


def _first_factors(idp, pool_id: str) -> list[str]:
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    return sorted(pool["Policies"]["SignInPolicy"]["AllowedFirstAuthFactors"])


def _until_factors(idp, pool_id: str, want: list[str], budget_s: float = 60.0) -> list[str]:
    """Poll DescribeUserPool until the first factors read ``want``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _first_factors(idp, pool_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"first factors read {seen!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """First factors without PASSWORD (WEB_AUTHN alone, or WEB_AUTHN with EMAIL_OTP) are refused by
    CreateUserPool and UpdateUserPool and change nothing; WEB_AUTHN beside PASSWORD is accepted.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito/latest/APIReference/API_CreateUserPool.html
    """
    idp = ctx.client("cognito-idp")
    name = ctx.unique_name("sim2real-pkonly-")

    def create(policies):
        return idp.create_user_pool(PoolName=name, UserPoolTier="ESSENTIALS", Policies=policies,
                                    UserPoolTags={"sim2real": CHECK})

    def guarded_create():
        made = create(_PASSKEY_ONLY)
        pid = made["UserPool"]["Id"]
        ctx.on_cleanup(_teardown(lambda p=pid: idp.delete_user_pool(UserPoolId=p),
                                 "ResourceNotFoundException"))
        return made

    got = _refused(guarded_create)
    assert got == _EXPECTED, f"CreateUserPool with WEB_AUTHN alone answered {got!r}, expected {_EXPECTED!r}"
    def guarded_create_with_code():
        made = create(_PASSKEY_AND_CODE)
        pid = made["UserPool"]["Id"]
        ctx.on_cleanup(_teardown(lambda p=pid: idp.delete_user_pool(UserPoolId=p),
                                 "ResourceNotFoundException"))
        return made

    got = _refused(guarded_create_with_code)
    assert got == _EXPECTED, f"CreateUserPool with EMAIL_OTP and WEB_AUTHN answered {got!r}, expected {_EXPECTED!r}"
    leaked = _pools_named(idp, name)
    assert leaked == [], f"the refused CreateUserPool still left {len(leaked)} pool(s) named as sent"

    pool_id = create(_PASSKEY_AND_PASSWORD)["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert _POOL_ID.fullmatch(pool_id), f"user pool id {pool_id!r} is outside the modelled pattern"
    both = sorted(_PASSKEY_AND_PASSWORD["SignInPolicy"]["AllowedFirstAuthFactors"])
    _until_factors(idp, pool_id, both)

    got = _refused(lambda: idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="ESSENTIALS",
                                                Policies=_PASSKEY_ONLY))
    assert got == _EXPECTED, f"UpdateUserPool with WEB_AUTHN alone answered {got!r}, expected {_EXPECTED!r}"
    kept = _first_factors(idp, pool_id)
    assert kept == both, f"after the refused update the first factors read {kept!r}, expected {both!r}"

    got = _refused(lambda: idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="ESSENTIALS",
                                                Policies=_PASSKEY_AND_CODE))
    assert got == _EXPECTED, (
        f"UpdateUserPool with EMAIL_OTP and WEB_AUTHN answered {got!r}, expected {_EXPECTED!r}")
    kept = _first_factors(idp, pool_id)
    assert kept == both, (
        f"after the refused EMAIL_OTP and WEB_AUTHN update the first factors read {kept!r}, "
        f"expected {both!r}")

    idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="ESSENTIALS", Policies=_PASSWORD_ONLY)
    _until_factors(idp, pool_id, ["PASSWORD"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
