"""connection-group-viewer-fallback-without-anycast-ip-list-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "connection-group-viewer-fallback-without-anycast-ip-list-rejected"
GROUP = "connection-group"
SERVICES = ["cloudfront"]

_OPTIMIZED_CACHE_POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"
_NEEDS_ANYCAST = "ViewerFallback requires a connection group with an AnycastIpListId."
#: A distribution is deletable only once disabled and Deployed.
_DIST_DELETE_DEADLINE_S = 1200


def _refusal_of(call) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call raises with its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _drop_group(cf, group_id: str) -> None:
    """Delete the disabled connection group with its current ETag; EntityNotFound is done."""
    try:
        etag = cf.get_connection_group(Identifier=group_id)["ETag"]
        cf.delete_connection_group(Id=group_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _drop_distribution(cf, dist_id: str) -> None:
    """Delete the disabled distribution once Deployed; NoSuchDistribution is done."""
    deadline = time.monotonic() + _DIST_DELETE_DEADLINE_S
    pause = 2.0  # back off: a ready target answers at once, a deploy takes minutes
    while True:
        try:
            got = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if got["Distribution"]["Status"] == "Deployed":
            cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {got['Distribution']['Status']!r} at deadline")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConnectionGroup refuses a ViewerFallback naming a distribution when the group has no
    Anycast static IP list (InvalidArgument), leaving the group unchanged; an empty one applies.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateConnectionGroup.html
    """
    cf = ctx.client("cloudfront")
    dist_id = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-fallback-"),
        "Comment": "sim2real viewer fallback target",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "origin-a",
            "DomainName": "example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin-a",
            "ViewerProtocolPolicy": "redirect-to-https",
            "CachePolicyId": _OPTIMIZED_CACHE_POLICY,
        },
    })["Distribution"]["Id"]
    ctx.on_cleanup(lambda d=dist_id: _drop_distribution(cf, d))

    made = cf.create_connection_group(
        Name=ctx.unique_name("sim2real-cg-"), Enabled=False,
        Tags={"Items": [{"Key": "sim2real", "Value": CHECK}]},
    )
    group_id = made["ConnectionGroup"]["Id"]
    ctx.on_cleanup(lambda g=group_id: _drop_group(cf, g))
    assert "AnycastIpListId" not in made["ConnectionGroup"], (
        f"a group created without a list reports one: {made['ConnectionGroup']['AnycastIpListId']!r}"
    )

    before = cf.get_connection_group(Identifier=group_id)
    code, msg = _refusal_of(lambda: cf.update_connection_group(
        Id=group_id, IfMatch=before["ETag"], ViewerFallback={"DistributionId": dist_id},
    ))
    assert code == "InvalidArgument", f"the fallback on a group with no list was refused with {code!r}"
    assert msg == _NEEDS_ANYCAST, f"the refusal message was {msg!r}"

    after = cf.get_connection_group(Identifier=group_id)
    assert after["ETag"] == before["ETag"], "the refused update still changed the group's ETag"
    assert "ViewerFallback" not in after["ConnectionGroup"], (
        f"the refused fallback was recorded: {after['ConnectionGroup']['ViewerFallback']!r}"
    )

    cleared = cf.update_connection_group(Id=group_id, IfMatch=after["ETag"], ViewerFallback={})
    final = cf.get_connection_group(Identifier=group_id)
    assert final["ETag"] == cleared["ETag"], "GetConnectionGroup's ETag differs from the update's"
    assert "ViewerFallback" not in final["ConnectionGroup"], (
        f"an empty fallback reads back as {final['ConnectionGroup']['ViewerFallback']!r}"
    )
    assert final["ConnectionGroup"]["Enabled"] is False, "the update changed the group's Enabled"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
