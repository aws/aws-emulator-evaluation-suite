"""legacy-query-string-cache-key-names-total-over-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legacy-query-string-cache-key-names-total-over-limit-rejected"
GROUP = "limits"
SERVICES = ["cloudfront"]

_TOTAL_CHARS = 512
_KEYS = 4
# One character of the 512-character total is spent on each listed name.
_ALLOWED_NAME_CHARS = _TOTAL_CHARS - _KEYS
_CLEANUP_DEADLINE_S = 1500.0
_REFUSAL = ("InvalidArgument", "The parameter Querystring Params are too long.")


def _keys_totalling(total: int) -> list[str]:
    """``_KEYS`` distinct parameter names, none over 128 characters, whose lengths sum to ``total``."""
    base, extra = divmod(total, _KEYS)
    sizes = [base + (1 if i < extra else 0) for i in range(_KEYS)]
    return [f"p{letter}" + letter * (size - 2) for letter, size in zip("wxyz", sizes)]


def _behavior_config(ctx, label: str, names: list[str]) -> dict:
    """Disabled distribution, one custom origin, default behavior caching on the named parameters."""
    return {
        "CallerReference": ctx.unique_name("sim2real-cfqt-ref-"),
        "Comment": label,
        "Enabled": False,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "total-origin",
                    "DomainName": ctx.unique_name("sim2real-cfqt-host-").lower() + ".example.org",
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "match-viewer",
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "total-origin",
            "ViewerProtocolPolicy": "allow-all",
            "ForwardedValues": {
                "QueryString": True,
                "Cookies": {"Forward": "none"},
                "QueryStringCacheKeys": {"Quantity": len(names), "Items": names},
            },
            "MinTTL": 0,
            "DefaultTTL": 60,
            "MaxTTL": 3600,
        },
    }


def _error_of(send, accepted_hook):
    """The (code, message) that ``send`` raises; an accepted call goes to ``accepted_hook``, then fails."""
    try:
        reply = send()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    accepted_hook(reply)
    raise AssertionError(f"expected a refusal; the call returned {reply!r}")


def _status_or_none(cf, dist_id: str):
    """(Status, ETag) of the distribution, or None once it is not found."""
    try:
        view = cf.get_distribution(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return None
        raise
    return view["Distribution"]["Status"], view["ETag"]


def _drop_distribution(cf, dist_id: str) -> None:
    """Delete the disabled distribution once Deployed; return when a read answers not-found."""
    limit = time.monotonic() + _CLEANUP_DEADLINE_S
    delay = 2.0
    deleted = False
    while True:
        state = _status_or_none(cf, dist_id)
        if state is None:
            return
        if not deleted and state[0] == "Deployed":
            cf.delete_distribution(Id=dist_id, IfMatch=state[1])
            deleted = True
            delay = 2.0
            continue
        if time.monotonic() > limit:
            raise AssertionError(f"distribution not gone at the deadline (status {state[0]!r}, delete sent: {deleted})")
        time.sleep(delay)
        delay = min(delay * 1.6, 20.0)


def _labelled(cf, label: str) -> list[str]:
    ids = []
    for page in cf.get_paginator("list_distributions").paginate():
        for summary in page["DistributionList"].get("Items", []):
            if summary.get("Comment") == label:
                ids.append(summary["Id"])
    return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Legacy query string cache key names of one behavior share 512 characters less one per name:
    four names at that total are stored as sent, one character more is refused on create and update.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cloudfront-limits.html
    """
    cf = ctx.client("cloudfront")
    at_limit = _keys_totalling(_ALLOWED_NAME_CHARS)
    one_over = _keys_totalling(_ALLOWED_NAME_CHARS + 1)
    assert max(map(len, one_over)) <= 128 and sum(map(len, one_over)) == _ALLOWED_NAME_CHARS + 1

    over_label = ctx.unique_name("sim2real-cfqt-over-")

    def _hook(reply):
        stray_id = reply["Distribution"]["Id"]
        ctx.on_cleanup(lambda d=stray_id: _drop_distribution(cf, d))

    refusal = _error_of(
        lambda: cf.create_distribution(DistributionConfig=_behavior_config(ctx, over_label, one_over)),
        _hook,
    )
    assert refusal == _REFUSAL, f"create with {_ALLOWED_NAME_CHARS + 1} name characters: expected {_REFUSAL!r}, got {refusal!r}"
    assert _labelled(cf, over_label) == [], "a distribution exists under the refused create's comment"

    keep_label = ctx.unique_name("sim2real-cfqt-keep-")
    reply = cf.create_distribution(DistributionConfig=_behavior_config(ctx, keep_label, at_limit))
    dist_id = reply["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _drop_distribution(cf, d))
    assert re.fullmatch(r"E[A-Z0-9]{8,}", dist_id), f"distribution id form {dist_id!r}"

    stored = cf.get_distribution_config(Id=dist_id)
    keys = stored["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]["QueryStringCacheKeys"]
    assert keys["Quantity"] == len(at_limit) and sorted(keys.get("Items", [])) == sorted(at_limit), (
        f"stored keys: Quantity={keys['Quantity']!r}, lengths {sorted(len(k) for k in keys.get('Items', []))!r}"
    )

    edited = stored["DistributionConfig"]
    edited["DefaultCacheBehavior"]["ForwardedValues"]["QueryStringCacheKeys"] = {
        "Quantity": len(one_over),
        "Items": one_over,
    }
    refusal = _error_of(
        lambda: cf.update_distribution(Id=dist_id, IfMatch=stored["ETag"], DistributionConfig=edited),
        lambda _reply: None,
    )
    assert refusal == _REFUSAL, f"update to {_ALLOWED_NAME_CHARS + 1} name characters: expected {_REFUSAL!r}, got {refusal!r}"

    again = cf.get_distribution_config(Id=dist_id)
    assert again["ETag"] == stored["ETag"], "the refused update produced a new configuration version"
    now = again["DistributionConfig"]["DefaultCacheBehavior"]["ForwardedValues"]["QueryStringCacheKeys"]
    assert sorted(now.get("Items", [])) == sorted(at_limit), (
        f"the refused update left {now['Quantity']!r} keys stored instead of the original {_KEYS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
