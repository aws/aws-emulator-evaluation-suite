"""response-headers-policy-comment-over-128-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-headers-policy-comment-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

_BOUND = 128
_POLICY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_WANT = ("InvalidArgument", "The parameter Comment is too big.")


def _refused_with(attempt) -> tuple[str, str]:
    """Code and message of the refusal; an accepted request raises with what came back."""
    try:
        reply = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a comment longer than {_BOUND} characters was accepted: {reply!r}")


def _rhp_config(name: str, comment: str) -> dict:
    return {
        "Name": name,
        "Comment": comment,
        "CustomHeadersConfig": {
            "Quantity": 1,
            "Items": [{"Header": "X-Sim-Label", "Value": "comment-bound", "Override": True}],
        },
    }


def _named(cf, ctx, name: str) -> list[str]:
    """Ids of custom response headers policies called ``name``; pages until the marker ends."""
    hits, marker = [], None
    while True:
        kwargs = {"Type": "custom", "MaxItems": "100"}
        if marker:
            kwargs["Marker"] = marker
        lst = cf.list_response_headers_policies(**kwargs)["ResponseHeadersPolicyList"]
        for row in lst.get("Items", []):
            rhp = row["ResponseHeadersPolicy"]
            if rhp["ResponseHeadersPolicyConfig"]["Name"] == name:
                hits.append(rhp["Id"])
        marker = lst.get("NextMarker")
        if not marker or (ctx.time_left() or 900.0) < 30:
            return hits


def _delete_rhp(cf, rhp_id: str) -> None:
    try:
        version = cf.get_response_headers_policy(Id=rhp_id)["ETag"]
        cf.delete_response_headers_policy(Id=rhp_id, IfMatch=version)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchResponseHeadersPolicy":
            raise


def _delete_by_name(cf, ctx, name: str) -> None:
    for rhp_id in _named(cf, ctx, name):
        _delete_rhp(cf, rhp_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A response headers policy stores a 128-character Comment and refuses 129 characters with
    InvalidArgument when created or updated; no policy appears and the stored one is unchanged.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ResponseHeadersPolicyConfig.html
    """
    cf = ctx.client("cloudfront")
    edge = "e" * _BOUND
    beyond = "f" * (_BOUND + 1)

    name = ctx.unique_name("sim2real-rhpcmt-")
    created = cf.create_response_headers_policy(ResponseHeadersPolicyConfig=_rhp_config(name, edge))
    rhp_id = created["ResponseHeadersPolicy"]["Id"]
    ctx.on_cleanup(lambda i=rhp_id: _delete_rhp(cf, i))
    assert isinstance(rhp_id, str) and _POLICY_ID.fullmatch(rhp_id), (
        f"the created response headers policy id is not a UUID: {rhp_id!r}"
    )
    before = cf.get_response_headers_policy_config(Id=rhp_id)
    assert isinstance(before["ETag"], str) and before["ETag"], (
        f"the response headers policy config read returned no ETag: {before.get('ETag')!r}"
    )
    kept = before["ResponseHeadersPolicyConfig"]["Comment"]
    assert kept == edge, f"a {_BOUND}-character comment was stored as {len(kept)} characters"

    rival = ctx.unique_name("sim2real-rhpcmt-")
    # Covers an acceptance the refusal below does not expect.
    ctx.on_cleanup(lambda n=rival: _delete_by_name(cf, ctx, n))
    outcome = _refused_with(lambda: cf.create_response_headers_policy(
        ResponseHeadersPolicyConfig=_rhp_config(rival, beyond)
    ))
    assert outcome == _WANT, f"create past the bound answered {outcome!r}, expected {_WANT!r}"
    stray = _named(cf, ctx, rival)
    assert stray == [], f"the refused create left {len(stray)} policy(ies) under its name"

    outcome = _refused_with(lambda: cf.update_response_headers_policy(
        Id=rhp_id, IfMatch=before["ETag"], ResponseHeadersPolicyConfig=_rhp_config(name, beyond)
    ))
    assert outcome == _WANT, f"update past the bound answered {outcome!r}, expected {_WANT!r}"
    later = cf.get_response_headers_policy_config(Id=rhp_id)
    still = later["ResponseHeadersPolicyConfig"]["Comment"]
    assert still == edge, f"the refused update left a {len(still)}-character comment"
    assert later["ETag"] == before["ETag"], (
        f"the refused update advanced the ETag {before['ETag']!r} -> {later['ETag']!r}"
    )

    cf.update_response_headers_policy(
        Id=rhp_id, IfMatch=later["ETag"], ResponseHeadersPolicyConfig=_rhp_config(name, "")
    )
    emptied = cf.get_response_headers_policy_config(Id=rhp_id)["ResponseHeadersPolicyConfig"]
    assert emptied.get("Comment", "") == "", (
        f"an update to an empty comment read back as {emptied.get('Comment')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
