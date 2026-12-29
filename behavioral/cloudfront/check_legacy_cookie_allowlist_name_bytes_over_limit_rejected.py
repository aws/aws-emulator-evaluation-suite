"""legacy-cookie-allowlist-name-bytes-over-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-cookie-allowlist-name-bytes-over-limit-rejected"
GROUP = "limits"
SERVICES = ["cloudfront"]

# The allowlist may hold 512 bytes of names minus one byte per listed cookie.
_NAME_BYTE_BUDGET = 512
_COOKIES = 5
_ALLOWED_BYTES = _NAME_BYTE_BUDGET - _COOKIES
_DEPLOY_WAIT_S = 1500.0
_OVER_MESSAGE = "The parameter Cookie Names are too long."


def _names(total_bytes: int) -> list[str]:
    """``_COOKIES`` distinct cookie names whose lengths add up to ``total_bytes``."""
    base, extra = divmod(total_bytes, _COOKIES)
    lengths = [base + (1 if i < extra else 0) for i in range(_COOKIES)]
    return [f"k{i}" + "c" * (n - 2) for i, n in enumerate(lengths)]


def _config(ctx, marker: str, cookie_names: list[str]) -> dict:
    """A disabled single-origin distribution whose default behavior allowlists the given cookies."""
    origin = f"{ctx.unique_name('sim2real-cfck-origin-').lower()}.example.com"
    return {
        "CallerReference": ctx.unique_name("sim2real-cfck-ref-"),
        "Comment": marker,
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "only-origin",
                    "DomainName": origin,
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "only-origin",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {
                "QueryString": False,
                "Cookies": {
                    "Forward": "whitelist",
                    "WhitelistedNames": {"Quantity": len(cookie_names), "Items": cookie_names},
                },
            },
            "MinTTL": 0,
            "DefaultTTL": 300,
            "MaxTTL": 600,
        },
    }


def _refusal(fn, on_success):
    """The (code, message) ``fn`` is refused with; a success is handed to ``on_success``, then raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success(result)
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_distribution(cf, dist_id: str) -> None:
    """Wait until the distribution is Deployed, delete it, then wait until it reads not-found."""
    deadline = time.monotonic() + _DEPLOY_WAIT_S
    pause = 2.0
    while True:
        try:
            got = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if got["Distribution"]["Status"] == "Deployed":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution never reached Deployed: {got['Distribution']['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    raise AssertionError("deleted distribution still readable at the deadline")


def _own_by_comment(cf, marker: str) -> list[str]:
    """Ids of distributions whose Comment is ``marker``, over every page."""
    found = []
    for page in cf.get_paginator("list_distributions").paginate():
        for item in page["DistributionList"].get("Items", []):
            if item.get("Comment") == marker:
                found.append(item["Id"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A legacy cookie allowlist is held to 512 bytes of names minus one per cookie: at the limit
    the distribution is created and reads back the names, one byte over is refused on create and update.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    over_names = _names(_ALLOWED_BYTES + 1)
    at_names = _names(_ALLOWED_BYTES)
    assert sum(map(len, over_names)) == _ALLOWED_BYTES + 1 and len(set(over_names)) == _COOKIES

    over_marker = ctx.unique_name("sim2real-cfck-over-")

    def _leaked(result):
        leaked_id = result["Distribution"]["Id"]
        ctx.on_cleanup(lambda d=leaked_id: _delete_distribution(cf, d))

    got = _refusal(
        lambda: cf.create_distribution(DistributionConfig=_config(ctx, over_marker, over_names)),
        _leaked,
    )
    assert got == ("InvalidArgument", _OVER_MESSAGE), (
        f"create with {_ALLOWED_BYTES + 1} name bytes: expected InvalidArgument, got {got!r}"
    )
    stray = _own_by_comment(cf, over_marker)
    assert stray == [], f"the refused create left {len(stray)} distribution(s) behind"

    at_marker = ctx.unique_name("sim2real-cfck-at-")
    created = cf.create_distribution(DistributionConfig=_config(ctx, at_marker, at_names))
    dist_id = created["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _delete_distribution(cf, d))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), f"distribution id has an unexpected form: {dist_id!r}"

    read = cf.get_distribution_config(Id=dist_id)
    cookies = read["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]["Cookies"]
    assert cookies["Forward"] == "whitelist", f"Forward read back as {cookies['Forward']!r}"
    stored = cookies["WhitelistedNames"]
    assert stored["Quantity"] == _COOKIES and sorted(stored["Items"]) == sorted(at_names), (
        f"allowlist read back with {stored['Quantity']!r} names of lengths "
        f"{sorted(len(n) for n in stored.get('Items', []))!r}"
    )

    grown = read["DistributionConfig"]
    grown["DefaultCacheBehavior"]["ForwardedValues"]["Cookies"]["WhitelistedNames"] = {
        "Quantity": _COOKIES,
        "Items": over_names,
    }
    got = _refusal(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=read["ETag"], DistributionConfig=grown),
        lambda _r: None,
    )
    assert got == ("InvalidArgument", _OVER_MESSAGE), (
        f"update to {_ALLOWED_BYTES + 1} name bytes: expected InvalidArgument, got {got!r}"
    )

    after = cf.get_distribution_config(Id=dist_id)
    kept = after["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]["Cookies"]
    assert after["ETag"] == read["ETag"], "a refused update must not mint a new configuration version"
    assert sorted(kept["WhitelistedNames"]["Items"]) == sorted(at_names), (
        "a refused update must leave the stored allowlist as it was"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
