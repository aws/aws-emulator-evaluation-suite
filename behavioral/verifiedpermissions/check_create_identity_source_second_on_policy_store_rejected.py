"""create-identity-source-second-on-policy-store-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-identity-source-second-on-policy-store-rejected"
GROUP = "limits"
SERVICES = ["verifiedpermissions"]

# Model patterns and lengths of policy store and identity source identifiers.
_STORE_ID = re.compile(r"[a-zA-Z0-9/_-]{1,200}")
_SOURCE_ID = re.compile(r"[a-zA-Z0-9-]{1,200}")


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but returned {got!r}")


def _pool_arn(ctx, idp) -> str:
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-idsrc-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    ctx.on_cleanup(_teardown(lambda pid=pool["Id"]: idp.delete_user_pool(UserPoolId=pid),
                             "ResourceNotFoundException"))
    region = re.escape(ctx.region)
    assert re.fullmatch(rf"{region}_[0-9a-zA-Z]+", pool["Id"]), "user pool Id is off its form"
    want = rf"arn:aws:cognito-idp:{region}:{ctx.account}:userpool/{re.escape(pool['Id'])}"
    assert re.fullmatch(want, pool["Arn"]), "user pool Arn does not name this Region, account and pool"
    return pool["Arn"]


def _store(ctx, avp) -> str:
    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"},
        description=ctx.unique_name("sim2real-behav-idsrc-"),
        tags={"sim2real": CHECK},
    )["policyStoreId"]
    assert _STORE_ID.fullmatch(store), f"policyStoreId of length {len(store)} is off the model pattern"
    ctx.on_cleanup(lambda: avp.delete_policy_store(policyStoreId=store))
    return store


def _attach(ctx, avp, store: str, pool_arn: str) -> str:
    """Creates an identity source, retrying only while a new policy store is not yet visible."""
    for attempt in range(8):
        try:
            source = avp.create_identity_source(
                policyStoreId=store,
                configuration={"cognitoUserPoolConfiguration": {"userPoolArn": pool_arn}},
            )["identitySourceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(2.0, 0.5 * 2 ** attempt))
    assert _SOURCE_ID.fullmatch(source), (
        f"identitySourceId of length {len(source)} is off the model pattern"
    )
    assert source != store, "CreateIdentitySource returned the policy store's own ID"
    ctx.on_cleanup(_teardown(
        lambda sid=source: avp.delete_identity_source(policyStoreId=store, identitySourceId=sid),
        "ResourceNotFoundException",
    ))
    return source


def _sources(avp, store: str) -> set[str]:
    pages = avp.get_paginator("list_identity_sources").paginate(policyStoreId=store)
    return {s["identitySourceId"] for page in pages for s in page["identitySources"]}


def _listed_with(avp, store: str, source: str, budget_s: float = 60.0) -> set[str]:
    """Polls ListIdentitySources until ``source`` is listed and returns every listed ID."""
    deadline = time.monotonic() + budget_s
    while True:
        held = _sources(avp, store)
        if source in held:
            return held
        if time.monotonic() > deadline:
            raise AssertionError(f"ListIdentitySources did not list the first source within {budget_s}s")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy store holds one identity source: a second one is refused with
    ServiceQuotaExceededException, while the same user pool attaches to another store.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/quotas.html
    """
    avp = ctx.client("verifiedpermissions")
    idp = ctx.client("cognito-idp")
    first_pool = _pool_arn(ctx, idp)
    second_pool = _pool_arn(ctx, idp)
    assert first_pool != second_pool, "two user pools were given the same Arn"
    store = _store(ctx, avp)
    spare = _store(ctx, avp)
    assert store != spare, "two policy stores were given the same ID"

    first = _attach(ctx, avp, store, first_pool)

    got = _refusal(lambda: avp.create_identity_source(
        policyStoreId=store,
        configuration={"cognitoUserPoolConfiguration": {"userPoolArn": second_pool}},
    ))
    assert got == ("ServiceQuotaExceededException", "Identity Source Limit Exceeded."), (
        f"a second identity source gave {got!r}"
    )

    held = _listed_with(avp, store, first)
    assert held == {first}, f"the store lists {len(held)} identity sources, expected only the first"

    elsewhere = _attach(ctx, avp, spare, second_pool)
    assert elsewhere != first, "the spare store's identity source repeats the first one's ID"
    detail = avp.get_identity_source(policyStoreId=spare, identitySourceId=elsewhere)
    named = detail["configuration"]["cognitoUserPoolConfiguration"]["userPoolArn"]
    assert named == second_pool, (
        "the spare store's identity source does not name the second user pool"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
