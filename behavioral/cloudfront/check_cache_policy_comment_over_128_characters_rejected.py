"""cache-policy-comment-over-128-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-policy-comment-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

_MAX_COMMENT = 128
_POLICY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_EXPECTED = ("InvalidArgument", "The parameter Comment is too big.")


def _rejection(send) -> tuple[str, str]:
    """The (code, message) CloudFront refused ``send`` with; raises when it was accepted."""
    try:
        out = send()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(f"CloudFront accepted a comment past its bound: {out!r}")


def _cache_config(name: str, comment: str) -> dict:
    return {
        "Name": name,
        "Comment": comment,
        "MinTTL": 0,
        "DefaultTTL": 60,
        "MaxTTL": 300,
        "ParametersInCacheKeyAndForwardedToOrigin": {
            "EnableAcceptEncodingGzip": False,
            "HeadersConfig": {"HeaderBehavior": "none"},
            "CookiesConfig": {"CookieBehavior": "none"},
            "QueryStringsConfig": {"QueryStringBehavior": "none"},
        },
    }


def _ids_with_name(cf, ctx, name: str) -> list[str]:
    """Every custom cache policy id whose Name is ``name``, paging to the end."""
    found, marker = [], None
    while True:
        args = {"Type": "custom", "MaxItems": "100"}
        if marker:
            args["Marker"] = marker
        listing = cf.list_cache_policies(**args)["CachePolicyList"]
        found += [
            entry["CachePolicy"]["Id"]
            for entry in listing.get("Items", [])
            if entry["CachePolicy"]["CachePolicyConfig"]["Name"] == name
        ]
        marker = listing.get("NextMarker")
        if not marker or (ctx.time_left() or 900.0) < 30:
            return found


def _delete_cache_policy(cf, policy_id: str) -> None:
    try:
        tag = cf.get_cache_policy(Id=policy_id)["ETag"]
        cf.delete_cache_policy(Id=policy_id, IfMatch=tag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCachePolicy":
            raise


def _delete_named(cf, ctx, name: str) -> None:
    for policy_id in _ids_with_name(cf, ctx, name):
        _delete_cache_policy(cf, policy_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A cache policy keeps a 128-character Comment and refuses a 129-character one with
    InvalidArgument on create and on update, leaving no new policy and the stored comment intact.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CachePolicyConfig.html
    """
    cf = ctx.client("cloudfront")
    full = "k" * _MAX_COMMENT
    over = "z" * (_MAX_COMMENT + 1)

    name = ctx.unique_name("sim2real-cpcmt-")
    made = cf.create_cache_policy(CachePolicyConfig=_cache_config(name, full))
    policy_id = made["CachePolicy"]["Id"]
    ctx.on_cleanup(lambda pid=policy_id: _delete_cache_policy(cf, pid))
    assert isinstance(policy_id, str) and _POLICY_ID.fullmatch(policy_id), (
        f"the created cache policy id is not a UUID: {policy_id!r}"
    )
    first = cf.get_cache_policy_config(Id=policy_id)
    assert isinstance(first["ETag"], str) and first["ETag"], (
        f"the cache policy config read returned no ETag: {first.get('ETag')!r}"
    )
    assert first["CachePolicyConfig"]["Comment"] == full, (
        f"the stored comment has {len(first['CachePolicyConfig']['Comment'])} characters, "
        f"expected {_MAX_COMMENT}"
    )

    other = ctx.unique_name("sim2real-cpcmt-")
    # An unexpected acceptance would create a policy; this removes it by name.
    ctx.on_cleanup(lambda n=other: _delete_named(cf, ctx, n))
    answer = _rejection(lambda: cf.create_cache_policy(CachePolicyConfig=_cache_config(other, over)))
    assert answer == _EXPECTED, (
        f"create with {_MAX_COMMENT + 1} comment characters answered {answer!r}, expected {_EXPECTED!r}"
    )
    made_anyway = _ids_with_name(cf, ctx, other)
    assert made_anyway == [], (
        f"{len(made_anyway)} cache policy(ies) exist under the refused name"
    )

    answer = _rejection(lambda: cf.update_cache_policy(
        Id=policy_id, IfMatch=first["ETag"], CachePolicyConfig=_cache_config(name, over)
    ))
    assert answer == _EXPECTED, (
        f"update to {_MAX_COMMENT + 1} comment characters answered {answer!r}, expected {_EXPECTED!r}"
    )
    unchanged = cf.get_cache_policy_config(Id=policy_id)
    assert unchanged["CachePolicyConfig"]["Comment"] == full, (
        f"after the refused update the comment has "
        f"{len(unchanged['CachePolicyConfig']['Comment'])} characters, expected {_MAX_COMMENT}"
    )
    assert unchanged["ETag"] == first["ETag"], (
        f"the refused update changed the ETag {first['ETag']!r} -> {unchanged['ETag']!r}"
    )

    shorter = "k" * (_MAX_COMMENT - 1)
    cf.update_cache_policy(
        Id=policy_id, IfMatch=unchanged["ETag"], CachePolicyConfig=_cache_config(name, shorter)
    )
    updated = cf.get_cache_policy_config(Id=policy_id)["CachePolicyConfig"]["Comment"]
    assert updated == shorter, (
        f"an accepted update left a comment of {len(updated)} characters, expected {len(shorter)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
