"""refresh-token-claims-and-expiry-follow-the-request."""
from __future__ import annotations

import base64
import datetime as dt
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-claims-and-expiry-follow-the-request"
GROUP = "tokens"
SERVICES = ["license-manager"]

_DAYS = 3
_PROPERTIES = ["zone-east", "pool-2", "tier-gold"]


def _throttled(fn, attempts: int = 6):
    """Call ``fn``, backing off on the service's own rate limit; any other error raises."""
    for n in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or n == attempts - 1:
                raise
            time.sleep(min(2 ** n, 16))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The JSON payload of a compact JWS, read without verifying its signature."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"the token has {len(parts)} dot-separated parts, not the 3 of a JWS"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _iso(value: str) -> dt.datetime:
    head = value.rstrip("Z").split(".")[0]
    return dt.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)


def _token_row(lm, token_id: str) -> dict:
    rows = _throttled(lambda: lm.list_tokens(TokenIds=[token_id]))["Tokens"]
    assert len(rows) == 1, f"ListTokens by id returned {len(rows)} rows, expected exactly 1"
    return rows[0]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A refresh token carries its license as the aud claim and the caller's properties as amr,
    lists with an expiry ExpirationInDays after it was made, and exchanges for an access token.

    Reference: https://docs.aws.amazon.com/license-manager/latest/APIReference/API_CreateToken.html
    """
    lm = ctx.client("license-manager")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    sku = ctx.unique_name("sim2real-behav-lmtok-sku-")
    created = _throttled(lambda: lm.create_license(
        LicenseName=ctx.unique_name("sim2real-behav-lmtok-"),
        ProductName="sim2real-behav-token-product",
        ProductSKU=sku,
        Issuer={"Name": ctx.unique_name("sim2real-behav-lmtok-issuer-")},
        HomeRegion=ctx.region,
        Validity={"Begin": (now - dt.timedelta(minutes=5)).strftime(stamp),
                  "End": (now + dt.timedelta(days=7)).strftime(stamp)},
        Entitlements=[{"Name": "named-users", "Unit": "Count", "MaxCount": 4,
                       "Overage": False, "AllowCheckIn": True}],
        Beneficiary=ctx.account,
        ConsumptionConfiguration={"RenewType": "None",
                                  "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 20}},
        ClientToken=str(uuid.uuid4()),
    ))
    license_arn, version = created["LicenseArn"], created["Version"]
    ctx.on_cleanup(_teardown(
        lambda a=license_arn, v=version: lm.delete_license(LicenseArn=a, SourceVersion=v),
        "ResourceNotFoundException"))

    before = dt.datetime.now(dt.timezone.utc)
    made = _throttled(lambda: lm.create_token(
        LicenseArn=license_arn, ExpirationInDays=_DAYS, TokenProperties=_PROPERTIES,
        ClientToken=str(uuid.uuid4())))
    after = dt.datetime.now(dt.timezone.utc)
    token_id = made["TokenId"]
    ctx.on_cleanup(_teardown(lambda t=token_id: lm.delete_token(TokenId=t),
                             "ResourceNotFoundException"))
    assert made["TokenType"] == "REFRESH_TOKEN", f"TokenType was {made['TokenType']!r}"
    assert str(uuid.UUID(token_id)) == token_id.lower(), "TokenId is not a UUID"

    claims = _claims(made["Token"])
    assert claims.get("aud") == license_arn, (
        f"the aud claim is not the license ARN; claim names were {sorted(claims)!r}")
    amr = claims.get("amr")
    assert isinstance(amr, list) and sorted(amr) == sorted(_PROPERTIES), (
        f"the amr claim holds {amr!r}, expected the token properties {_PROPERTIES!r}")

    row = _token_row(lm, token_id)
    assert row["Status"] == "AVAILABLE", f"a new token listed as {row['Status']!r}"
    assert row["LicenseArn"] == license_arn, "the listed token names another license"
    assert row["TokenProperties"] == _PROPERTIES, (
        f"listed TokenProperties {row['TokenProperties']!r}, expected {_PROPERTIES!r}")
    expires = _iso(row["ExpirationTime"])
    slack = dt.timedelta(seconds=5)
    issued = expires - dt.timedelta(days=_DAYS)
    assert before - slack <= issued <= after + slack, (
        f"ExpirationTime {row['ExpirationTime']!r} is not {_DAYS} days after the CreateToken call")

    by_license = _throttled(lambda: lm.list_tokens(
        Filters=[{"Name": "LicenseArns", "Values": [license_arn]}]))["Tokens"]
    assert [t["TokenId"] for t in by_license] == [token_id], (
        f"filtering by the license listed {len(by_license)} token(s), expected only this one")

    access = _throttled(lambda: lm.get_access_token(Token=made["Token"], TokenProperties=_PROPERTIES))["AccessToken"]
    assert len(access.split(".")) == 3, "the access token is not a compact JWS"

    _throttled(lambda: lm.delete_token(TokenId=token_id))
    gone = _token_row(lm, token_id)
    assert gone["Status"] == "DELETED", f"a deleted token listed as {gone['Status']!r}"
    cut = _iso(gone["ExpirationTime"])
    assert before - slack <= cut < expires, (
        "a deleted token's ExpirationTime did not move to between its creation and its "
        f"original expiry: {gone['ExpirationTime']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
