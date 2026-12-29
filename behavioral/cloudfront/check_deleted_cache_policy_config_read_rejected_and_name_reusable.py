"""deleted-cache-policy-config-read-rejected-and-name-reusable."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-cache-policy-config-read-rejected-and-name-reusable"
GROUP = "cache-policy"
SERVICES = ["cloudfront"]
_POLICY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


def _policy_config(name: str, comment: str) -> dict:
    return {
        "Name": name,
        "Comment": comment,
        "DefaultTTL": 120,
        "MaxTTL": 600,
        "MinTTL": 1,
        "ParametersInCacheKeyAndForwardedToOrigin": {
            "EnableAcceptEncodingGzip": False,
            "HeadersConfig": {"HeaderBehavior": "none"},
            "CookiesConfig": {"CookieBehavior": "none"},
            "QueryStringsConfig": {"QueryStringBehavior": "none"},
        },
    }


def _drop(cf, policy_id: str) -> None:
    cf.delete_cache_policy(Id=policy_id, IfMatch=cf.get_cache_policy(Id=policy_id)["ETag"])


def _custom_ids(cf, ctx) -> set:
    """Every custom cache policy id, following NextMarker to the last page."""
    ids, marker = set(), None
    while (ctx.time_left() or 900.0) > 30:
        page = cf.list_cache_policies(Type="custom", **({"Marker": marker} if marker else {}))
        listing = page["CachePolicyList"]
        ids.update(i["CachePolicy"]["Id"] for i in listing.get("Items") or [])
        marker = listing.get("NextMarker")
        if not marker:
            return ids
    raise AssertionError("ran out of time paging ListCachePolicies")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteCachePolicy, GetCachePolicyConfig for the old id is refused NoSuchCachePolicy,
    the custom listing drops it, and the freed name creates a new policy under a new id.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_GetCachePolicyConfig.html
    """
    cf = ctx.client("cloudfront")
    name = ctx.unique_name("sim2real-cpgone-")[:128]

    first = cf.create_cache_policy(CachePolicyConfig=_policy_config(name, "first holder"))
    old_id = first["CachePolicy"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop(cf, old_id), "NoSuchCachePolicy"))
    assert re.fullmatch(_POLICY_ID, old_id), "CreateCachePolicy answered an Id that is not a UUID"

    config = cf.get_cache_policy_config(Id=old_id)
    assert config["CachePolicyConfig"]["Name"] == name, "the config read names another policy"
    assert config["CachePolicyConfig"]["Comment"] == "first holder", (
        f"the config read answered Comment {config['CachePolicyConfig']['Comment']!r}"
    )

    listed_by = time.monotonic() + 60
    while old_id not in _custom_ids(cf, ctx):
        assert time.monotonic() < listed_by, "ListCachePolicies Type=custom never lists the new policy"
        time.sleep(2)

    cf.delete_cache_policy(Id=old_id, IfMatch=config["ETag"])

    got = _refusal(lambda: cf.get_cache_policy_config(Id=old_id))
    assert got == ("NoSuchCachePolicy", "The specified cache policy does not exist."), (
        f"reading the deleted policy's config answered {got!r}"
    )
    deadline = time.monotonic() + 60
    while old_id in _custom_ids(cf, ctx):
        assert time.monotonic() < deadline, "ListCachePolicies still lists the deleted policy"
        time.sleep(2)

    second = cf.create_cache_policy(CachePolicyConfig=_policy_config(name, "second holder"))
    new_id = second["CachePolicy"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop(cf, new_id), "NoSuchCachePolicy"))
    assert re.fullmatch(_POLICY_ID, new_id), "the recreated policy's Id is not a UUID"
    assert new_id != old_id, "the recreated policy reused the deleted policy's id"
    reread = cf.get_cache_policy_config(Id=new_id)["CachePolicyConfig"]
    assert (reread["Name"], reread["Comment"]) == (name, "second holder"), (
        f"the recreated policy reads back {reread['Name'] == name!r}/{reread['Comment']!r}"
    )
    still = _refusal(lambda: cf.get_cache_policy_config(Id=old_id))
    assert still == ("NoSuchCachePolicy", "The specified cache policy does not exist."), (
        f"after the name was reused the old id answered {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
