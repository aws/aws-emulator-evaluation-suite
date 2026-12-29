"""legacy-query-string-cache-key-over-128-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-query-string-cache-key-over-128-characters-rejected"
GROUP = "limits"
SERVICES = ["cloudfront"]

_KEY_CHARS = 128
_TEARDOWN_DEADLINE_S = 1500.0
_TOO_LONG = "The parameter QueryStringCacheKeys settings are invalid."


def _key(length: int) -> str:
    """A query string parameter name of exactly ``length`` characters."""
    return "q" + "z" * (length - 1)


def _distribution_config(ctx, comment: str, cache_keys: list[str]) -> dict:
    """A disabled distribution with one custom origin whose default behavior caches on ``cache_keys``."""
    host = ctx.unique_name("sim2real-cfqs-").lower() + ".example.com"
    return {
        "CallerReference": ctx.unique_name("sim2real-cfqs-call-"),
        "Comment": comment,
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "qs-origin",
                    "DomainName": host,
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "qs-origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "ForwardedValues": {
                "QueryString": True,
                "QueryStringCacheKeys": {"Quantity": len(cache_keys), "Items": cache_keys},
                "Cookies": {"Forward": "none"},
            },
            "MinTTL": 0,
            "DefaultTTL": 120,
            "MaxTTL": 240,
        },
    }


def _refused(call, if_accepted):
    """Return the (code, message) ``call`` is refused with; on success run ``if_accepted`` and raise."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    if_accepted(answer)
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _gone(cf, dist_id: str) -> bool:
    try:
        cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return True
        raise
    return False


def _remove(cf, dist_id: str) -> None:
    """Delete a disabled distribution once it is Deployed, and wait until a read finds it gone."""
    stop = time.monotonic() + _TEARDOWN_DEADLINE_S
    nap = 1.0
    while True:
        try:
            view = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if view["Distribution"]["Status"] == "Deployed":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"still {view['Distribution']['Status']!r} at the teardown deadline")
        time.sleep(nap)
        nap = min(nap * 2, 15.0)
    cf.delete_distribution(Id=dist_id, IfMatch=view["ETag"])
    nap = 1.0
    while not _gone(cf, dist_id):
        if time.monotonic() > stop:
            raise AssertionError("the deleted distribution still reads back at the teardown deadline")
        time.sleep(nap)
        nap = min(nap * 2, 15.0)


def _ids_with_comment(cf, comment: str) -> list[str]:
    hits = []
    for page in cf.get_paginator("list_distributions").paginate():
        hits.extend(d["Id"] for d in page["DistributionList"].get("Items", []) if d.get("Comment") == comment)
    return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A legacy query string cache key name may be 128 characters: a distribution caching on one
    that long is created and reads it back, while 129 characters is refused on create and update.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    longest = _key(_KEY_CHARS)
    too_long = _key(_KEY_CHARS + 1)
    assert (len(longest), len(too_long)) == (_KEY_CHARS, _KEY_CHARS + 1)

    refused_comment = ctx.unique_name("sim2real-cfqs-refused-")

    def _register(answer):
        made = answer["Distribution"]["Id"]
        ctx.on_cleanup(lambda d=made: _remove(cf, d))

    outcome = _refused(
        lambda: cf.create_distribution(
            DistributionConfig=_distribution_config(ctx, refused_comment, [too_long])
        ),
        _register,
    )
    assert outcome == ("InvalidArgument", _TOO_LONG), (
        f"create caching on a {_KEY_CHARS + 1}-character key: expected InvalidArgument, got {outcome!r}"
    )
    left = _ids_with_comment(cf, refused_comment)
    assert not left, f"{len(left)} distribution(s) exist after the refused create"

    kept_comment = ctx.unique_name("sim2real-cfqs-kept-")
    made = cf.create_distribution(DistributionConfig=_distribution_config(ctx, kept_comment, [longest]))
    dist_id = made["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _remove(cf, d))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), f"unexpected distribution id form {dist_id!r}"

    first = cf.get_distribution_config(Id=dist_id)
    forwarded = first["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]
    assert forwarded["QueryString"] is True, f"QueryString read back as {forwarded['QueryString']!r}"
    keys = forwarded["QueryStringCacheKeys"]
    assert keys["Quantity"] == 1 and keys.get("Items") == [longest], (
        f"cache keys read back as Quantity={keys['Quantity']!r} with lengths "
        f"{[len(k) for k in keys.get('Items', [])]!r}"
    )

    changed = first["DistributionConfig"]
    changed["DefaultCacheBehavior"]["ForwardedValues"]["QueryStringCacheKeys"] = {
        "Quantity": 1,
        "Items": [too_long],
    }
    outcome = _refused(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=first["ETag"], DistributionConfig=changed),
        lambda _answer: None,
    )
    assert outcome == ("InvalidArgument", _TOO_LONG), (
        f"update to a {_KEY_CHARS + 1}-character key: expected InvalidArgument, got {outcome!r}"
    )

    second = cf.get_distribution_config(Id=dist_id)
    assert second["ETag"] == first["ETag"], "the refused update minted a new configuration version"
    still = second["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]["QueryStringCacheKeys"]
    assert still.get("Items") == [longest], (
        f"the refused update changed the cache keys to lengths {[len(k) for k in still.get('Items', [])]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
