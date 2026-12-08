"""create-token-with-four-token-properties-rejected."""
from __future__ import annotations

import base64
import datetime as dt
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-token-with-four-token-properties-rejected"
GROUP = "tokens"
SERVICES = ["license-manager"]

_THREE = ["seat-pool:alpha", "site:lab-7", "tier:standard"]
_FOUR = _THREE + ["region-lock:none"]


def _throttled(fn, attempts: int = 6):
    """Call ``fn``, backing off on the service's own rate refusal, at most ``attempts`` times."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "RateLimitExceededException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _gone_ok(undo, *not_found: str):
    """A teardown that treats only ``not_found`` codes as already deleted and raises on anything else."""

    def run_undo() -> None:
        try:
            _throttled(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload of a compact JWS, without its signature."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"the refresh token has {len(parts)} dot-separated parts, expected 3"
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


def _tokens_for(lm, license_arn: str) -> dict:
    """Every token ListTokens returns for one license, keyed by TokenId."""
    found: dict = {}
    kwargs = {"Filters": [{"Name": "LicenseArns", "Values": [license_arn]}]}
    while True:
        page = _throttled(lambda: lm.list_tokens(**kwargs))
        for tok in page.get("Tokens", []):
            found[tok["TokenId"]] = tok
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateToken embeds up to three caller TokenProperties in the refresh token's amr claim and
    refuses a fourth as an invalid parameter value, minting no token for that request.
    """
    lm = ctx.client("license-manager")
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    stamp = "%Y-%m-%dT%H:%M:%SZ"

    lic = _throttled(lambda: lm.create_license(
        LicenseName=ctx.unique_name("sim2real-behav-lm-tok-"),
        ProductName="sim2real-behav-lm-token-product",
        ProductSKU=ctx.unique_name("sim2real-behav-lm-toksku-"),
        Issuer={"Name": ctx.unique_name("sim2real-behav-lm-tokiss-")},
        HomeRegion=ctx.region,
        Validity={"Begin": now.strftime(stamp), "End": (now + dt.timedelta(days=2)).strftime(stamp)},
        Entitlements=[{"Name": "Seats", "Unit": "Count", "MaxCount": 3, "AllowCheckIn": True}],
        Beneficiary=ctx.account,
        ConsumptionConfiguration={"RenewType": "None",
                                  "ProvisionalConfiguration": {"MaxTimeToLiveInMinutes": 60}},
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    license_arn, version = lic["LicenseArn"], lic["Version"]
    ctx.on_cleanup(_gone_ok(lambda a=license_arn, v=version: lm.delete_license(
        LicenseArn=a, SourceVersion=v), "ResourceNotFoundException"))
    assert license_arn.startswith(f"arn:aws:license-manager::{ctx.account}:license:l-"), (
        f"CreateLicense returned an ARN of unexpected shape: {license_arn.split(':')[:5]!r}"
    )

    made = _throttled(lambda: lm.create_token(
        LicenseArn=license_arn, TokenProperties=_THREE, ExpirationInDays=1,
        ClientToken=str(uuid.uuid4())))
    token_id = made["TokenId"]
    ctx.on_cleanup(_gone_ok(lambda t=token_id: lm.delete_token(TokenId=t),
                            "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", token_id), (
        f"TokenId is {len(token_id)} characters and not a lowercase UUID"
    )
    assert made["TokenType"] == "REFRESH_TOKEN", f"TokenType was {made['TokenType']!r}"
    claims = _claims(made["Token"])
    assert claims.get("amr") == _THREE, (
        f"the token's amr claim was {claims.get('amr')!r}, expected the three properties sent"
    )
    assert claims.get("aud") == license_arn, (
        f"the token's aud claim is a {type(claims.get('aud')).__name__} that is not the license ARN"
    )

    listed = _tokens_for(lm, license_arn)
    assert set(listed) == {token_id}, (
        f"ListTokens for the license returned {len(listed)} token(s), expected exactly the one created"
    )
    assert listed[token_id]["TokenProperties"] == _THREE, (
        f"ListTokens shows TokenProperties {listed[token_id]['TokenProperties']!r}"
    )
    assert listed[token_id]["LicenseArn"] == license_arn, "ListTokens names another license"

    try:
        extra = lm.create_token(LicenseArn=license_arn, TokenProperties=_FOUR,
                                ExpirationInDays=1, ClientToken=str(uuid.uuid4()))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_gone_ok(lambda t=extra["TokenId"]: lm.delete_token(TokenId=t),
                                "ResourceNotFoundException"))
        raise AssertionError("CreateToken accepted four TokenProperties; the limit is three")
    want = (
        "InvalidParameterValueException",
        f"1 validation error detected: Value '[{', '.join(_FOUR)}]' at 'tokenProperties' "
        "failed to satisfy constraint: Member must have length less than or equal to 3",
    )
    assert got == want, f"four TokenProperties were refused with {got!r}, expected {want!r}"

    after = _tokens_for(lm, license_arn)
    assert set(after) == {token_id}, (
        f"after the refused request the license holds {len(after)} token(s), expected only the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
