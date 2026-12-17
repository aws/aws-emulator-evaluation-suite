"""list-identity-pools-item-matches-describe-and-deleted-pool-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-identity-pools-item-matches-describe-and-deleted-pool-rejected"
GROUP = "identity-pool-listing"
SERVICES = ["cognito-identity"]

_POOL_ID = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_PAGES = 40


def _own_listing(ci, wanted):
    """{IdentityPoolId: list item} for the ids in ``wanted``, read across every page."""
    found, token = {}, None
    for _ in range(_MAX_PAGES):
        kwargs = {"MaxResults": 60}
        if token:
            kwargs["NextToken"] = token
        page = ci.list_identity_pools(**kwargs)
        for item in page["IdentityPools"]:
            if item["IdentityPoolId"] in wanted:
                found[item["IdentityPoolId"]] = item
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"ListIdentityPools still paging after {_MAX_PAGES} pages")


def _settled_listing(ci, wanted, done, timeout_s=60.0):
    """Poll the own-pool listing until ``done(listing)``; raise with the last listing on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        listing = _own_listing(ci, wanted)
        if done(listing):
            return listing
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never settled in {timeout_s:.0f}s: {listing!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_pool(ci, pool_id):
    try:
        ci.delete_identity_pool(IdentityPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Each ListIdentityPools item carries exactly the id and name DescribeIdentityPool reports,
    a rename included; a deleted pool leaves the listing and Describe and Update refuse its id.
    """
    ci = ctx.client("cognito-identity")
    keep_name = ctx.unique_name("sim2real-behav-cogid-lst-keep-")
    gone_name = ctx.unique_name("sim2real-behav-cogid-lst-gone-")
    renamed = ctx.unique_name("sim2real-behav-cogid-lst-renamed-")
    tag = {"sim2real": CHECK}

    keep_id = ci.create_identity_pool(
        IdentityPoolName=keep_name, AllowUnauthenticatedIdentities=False, IdentityPoolTags=tag
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda pid=keep_id: _delete_pool(ci, pid))
    assert _POOL_ID.fullmatch(keep_id) and keep_id.startswith(f"{ctx.region}:"), (
        f"pool id {keep_id!r} is not <region>:<guid>"
    )
    gone_id = ci.create_identity_pool(
        IdentityPoolName=gone_name, AllowUnauthenticatedIdentities=False, IdentityPoolTags=tag
    )["IdentityPoolId"]
    ctx.on_cleanup(lambda pid=gone_id: _delete_pool(ci, pid))
    assert _POOL_ID.fullmatch(gone_id) and gone_id.startswith(f"{ctx.region}:"), (
        f"pool id {gone_id!r} is not <region>:<guid>"
    )
    assert keep_id != gone_id, f"two pools were given one id {keep_id!r}"

    # A rename through UpdateIdentityPool must reach both reads.
    ci.update_identity_pool(
        IdentityPoolId=gone_id, IdentityPoolName=renamed, AllowUnauthenticatedIdentities=False
    )
    want_names = {keep_id: keep_name, gone_id: renamed}
    described = {}
    for pid in (keep_id, gone_id):
        d = ci.describe_identity_pool(IdentityPoolId=pid)
        described[pid] = {"IdentityPoolId": d["IdentityPoolId"], "IdentityPoolName": d["IdentityPoolName"]}
    assert described == {p: {"IdentityPoolId": p, "IdentityPoolName": n} for p, n in want_names.items()}, (
        f"DescribeIdentityPool answered {described!r}, expected names {want_names!r}"
    )
    listing = _settled_listing(
        ci, set(want_names),
        lambda got: {p: got.get(p, {}).get("IdentityPoolName") for p in want_names} == want_names,
    )
    assert listing == described, (
        f"ListIdentityPools items {listing!r} differ from DescribeIdentityPool {described!r}"
    )

    ci.delete_identity_pool(IdentityPoolId=gone_id)
    listing = _settled_listing(ci, set(want_names), lambda got: gone_id not in got)
    assert listing == {keep_id: described[keep_id]}, (
        f"after deleting one pool the listing holds {listing!r}, expected only the surviving pool"
    )
    not_found = ("ResourceNotFoundException", f"IdentityPool '{gone_id}' not found.")
    got = _refusal(lambda: ci.describe_identity_pool(IdentityPoolId=gone_id))
    assert got == not_found, f"DescribeIdentityPool of the deleted pool gave {got!r}, expected {not_found!r}"
    got = _refusal(lambda: ci.update_identity_pool(
        IdentityPoolId=gone_id, IdentityPoolName=gone_name, AllowUnauthenticatedIdentities=False
    ))
    assert got == not_found, f"UpdateIdentityPool of the deleted pool gave {got!r}, expected {not_found!r}"
    kept = ci.describe_identity_pool(IdentityPoolId=keep_id)
    assert (kept["IdentityPoolId"], kept["IdentityPoolName"]) == (keep_id, keep_name), (
        f"the surviving pool now describes as {kept['IdentityPoolId']!r}/{kept['IdentityPoolName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
