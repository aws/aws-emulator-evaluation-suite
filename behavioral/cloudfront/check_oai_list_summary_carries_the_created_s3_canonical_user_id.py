"""oai-list-summary-carries-the-created-s3-canonical-user-id."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oai-list-summary-carries-the-created-s3-canonical-user-id"
GROUP = "origin-access-identity"
SERVICES = ["cloudfront"]

_GONE_MSG = "The specified CloudFront origin access identity does not exist."
_LIST_DEADLINE_S = 120


def _code_and_message(call) -> tuple[str, str]:
    """What ``call`` is refused with; a call that succeeds raises."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a success: {out!r}")


def _delete_identity(cf, oai_id: str) -> None:
    """Delete with the identity's current ETag; NoSuchCloudFrontOriginAccessIdentity is done."""
    try:
        etag = cf.get_cloud_front_origin_access_identity(Id=oai_id)["ETag"]
        cf.delete_cloud_front_origin_access_identity(Id=oai_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchCloudFrontOriginAccessIdentity":
            raise


def _listed(cf, oai_id: str) -> dict | None:
    """The identity's summary from every page of ListCloudFrontOriginAccessIdentities, or None."""
    for page in cf.get_paginator("list_cloud_front_origin_access_identities").paginate():
        for item in page["CloudFrontOriginAccessIdentityList"].get("Items", []):
            if item["Id"] == oai_id:
                return item
    return None


def _poll_listing(cf, oai_id: str, settled) -> dict | None:
    deadline = time.monotonic() + _LIST_DEADLINE_S
    entry = _listed(cf, oai_id)
    while not settled(entry) and time.monotonic() < deadline:
        time.sleep(2)
        entry = _listed(cf, oai_id)
    return entry


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The S3CanonicalUserId CreateCloudFrontOriginAccessIdentity returns is the one the list
    summary and GetCloudFrontOriginAccessIdentity carry, unchanged by a comment update.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateCloudFrontOriginAccessIdentity.html
    """
    cf = ctx.client("cloudfront")
    first_comment = ctx.unique_name("sim2real-oai-a-")
    made = cf.create_cloud_front_origin_access_identity(CloudFrontOriginAccessIdentityConfig={
        "CallerReference": ctx.unique_name("sim2real-oai-ref-"), "Comment": first_comment,
    })
    oai = made["CloudFrontOriginAccessIdentity"]
    oai_id = oai["Id"]
    ctx.on_cleanup(lambda i=oai_id: _delete_identity(cf, i))
    canonical = oai["S3CanonicalUserId"]
    assert isinstance(canonical, str) and re.fullmatch(r"[0-9a-f]{96}", canonical), (
        f"create returned S3CanonicalUserId {canonical!r}, not 96 lowercase hex characters"
    )

    entry = _poll_listing(cf, oai_id, lambda e: e is not None)
    assert entry is not None, "the new identity never appeared in ListCloudFrontOriginAccessIdentities"
    assert entry["S3CanonicalUserId"] == canonical, (
        "the list summary carries a different S3CanonicalUserId from the create response "
        f"(lengths {len(entry['S3CanonicalUserId'])} and {len(canonical)})"
    )
    assert entry["Comment"] == first_comment, f"the list summary's Comment is {entry['Comment']!r}"

    got = cf.get_cloud_front_origin_access_identity(Id=oai_id)
    assert got["CloudFrontOriginAccessIdentity"]["S3CanonicalUserId"] == canonical, (
        "GetCloudFrontOriginAccessIdentity carries a different S3CanonicalUserId from the create"
    )

    second_comment = ctx.unique_name("sim2real-oai-b-")
    updated = cf.update_cloud_front_origin_access_identity(
        Id=oai_id, IfMatch=got["ETag"],
        CloudFrontOriginAccessIdentityConfig={
            "CallerReference": got["CloudFrontOriginAccessIdentity"][
                "CloudFrontOriginAccessIdentityConfig"]["CallerReference"],
            "Comment": second_comment,
        },
    )
    assert updated["CloudFrontOriginAccessIdentity"]["S3CanonicalUserId"] == canonical, (
        "the comment update changed the identity's S3CanonicalUserId"
    )
    entry = _poll_listing(cf, oai_id, lambda e: e is not None and e["Comment"] == second_comment)
    assert entry is not None and entry["Comment"] == second_comment, (
        f"the list summary never showed the updated comment: {entry and entry['Comment']!r}"
    )
    assert entry["S3CanonicalUserId"] == canonical, (
        "after the comment update the list summary carries a different S3CanonicalUserId"
    )

    cf.delete_cloud_front_origin_access_identity(Id=oai_id, IfMatch=updated["ETag"])
    entry = _poll_listing(cf, oai_id, lambda e: e is None)
    assert entry is None, "the deleted identity is still listed"
    code, msg = _code_and_message(lambda: cf.get_cloud_front_origin_access_identity(Id=oai_id))
    assert (code, msg) == ("NoSuchCloudFrontOriginAccessIdentity", _GONE_MSG), (
        f"reading the deleted identity gave {code!r}: {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
