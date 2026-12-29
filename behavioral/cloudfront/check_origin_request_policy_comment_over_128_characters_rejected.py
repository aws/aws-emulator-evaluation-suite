"""origin-request-policy-comment-over-128-characters-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-request-policy-comment-over-128-characters-rejected"
GROUP = "validation"
SERVICES = ["cloudfront"]

_LIMIT = 128
_POLICY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_TOO_BIG = "The parameter Comment is too big."


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the over-long comment was accepted: {answered!r}")


def _policy_config(name: str, comment: str) -> dict:
    return {
        "Name": name,
        "Comment": comment,
        "HeadersConfig": {"HeaderBehavior": "none"},
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": {"QueryStringBehavior": "none"},
    }


def _custom_policies_named(cf, ctx, name: str) -> list[str]:
    """Ids of every custom origin request policy called ``name``, across all pages."""
    ids, marker = [], None
    while True:
        page = cf.list_origin_request_policies(
            Type="custom", MaxItems="100", **({"Marker": marker} if marker else {})
        )["OriginRequestPolicyList"]
        for item in page.get("Items", []):
            policy = item["OriginRequestPolicy"]
            if policy["OriginRequestPolicyConfig"]["Name"] == name:
                ids.append(policy["Id"])
        marker = page.get("NextMarker")
        if not marker or (ctx.time_left() or 900.0) < 30:
            return ids


def _remove_policy(cf, policy_id: str) -> None:
    try:
        etag = cf.get_origin_request_policy(Id=policy_id)["ETag"]
        cf.delete_origin_request_policy(Id=policy_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginRequestPolicy":
            raise


def _remove_policies_named(cf, ctx, name: str) -> None:
    for policy_id in _custom_policies_named(cf, ctx, name):
        _remove_policy(cf, policy_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An origin request policy Comment of 128 characters is stored, one of 129 is refused with
    InvalidArgument on create and on update, and neither refusal creates or changes a policy.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_OriginRequestPolicyConfig.html
    """
    cf = ctx.client("cloudfront")
    at_limit = "a" * _LIMIT
    past_limit = "b" * (_LIMIT + 1)

    kept_name = ctx.unique_name("sim2real-orpcmt-")
    created = cf.create_origin_request_policy(
        OriginRequestPolicyConfig=_policy_config(kept_name, at_limit)
    )
    kept_id = created["OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda pid=kept_id: _remove_policy(cf, pid))
    assert isinstance(kept_id, str) and _POLICY_ID.fullmatch(kept_id), (
        f"the created origin request policy id is not a UUID: {kept_id!r}"
    )
    stored = cf.get_origin_request_policy(Id=kept_id)
    assert stored["OriginRequestPolicy"]["Id"] == kept_id, (
        "reading the policy back returned a different id"
    )
    assert isinstance(stored["ETag"], str) and stored["ETag"], (
        f"the origin request policy read returned no ETag: {stored.get('ETag')!r}"
    )
    stored_comment = stored["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Comment"]
    assert stored_comment == at_limit, (
        f"a {_LIMIT}-character comment read back as {len(stored_comment)} characters: "
        f"{stored_comment!r}"
    )

    refused_name = ctx.unique_name("sim2real-orpcmt-")
    # Registered before the call so an unexpected acceptance does not leave a policy behind.
    ctx.on_cleanup(lambda n=refused_name: _remove_policies_named(cf, ctx, n))
    got = _refusal(lambda: cf.create_origin_request_policy(
        OriginRequestPolicyConfig=_policy_config(refused_name, past_limit)
    ))
    assert got == ("InvalidArgument", _TOO_BIG), (
        f"creating with a {_LIMIT + 1}-character comment answered {got!r}, "
        f"expected {('InvalidArgument', _TOO_BIG)!r}"
    )
    leaked = _custom_policies_named(cf, ctx, refused_name)
    assert leaked == [], f"the refused create still made {len(leaked)} policy(ies) of that name"

    got = _refusal(lambda: cf.update_origin_request_policy(
        Id=kept_id, IfMatch=stored["ETag"],
        OriginRequestPolicyConfig=_policy_config(kept_name, past_limit),
    ))
    assert got == ("InvalidArgument", _TOO_BIG), (
        f"updating to a {_LIMIT + 1}-character comment answered {got!r}, "
        f"expected {('InvalidArgument', _TOO_BIG)!r}"
    )
    after = cf.get_origin_request_policy(Id=kept_id)
    after_comment = after["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Comment"]
    assert after_comment == at_limit, (
        f"the refused update changed the comment to {len(after_comment)} characters"
    )
    assert after["ETag"] == stored["ETag"], (
        f"the refused update moved the ETag from {stored['ETag']!r} to {after['ETag']!r}"
    )

    replacement = "c" * _LIMIT
    cf.update_origin_request_policy(
        Id=kept_id, IfMatch=after["ETag"],
        OriginRequestPolicyConfig=_policy_config(kept_name, replacement),
    )
    final = cf.get_origin_request_policy(Id=kept_id)
    final_comment = final["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Comment"]
    assert final_comment == replacement, (
        f"an update to another {_LIMIT}-character comment read back as {final_comment!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
