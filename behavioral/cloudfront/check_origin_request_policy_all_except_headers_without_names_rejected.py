"""origin-request-policy-all-except-headers-without-names-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-request-policy-all-except-headers-without-names-rejected"
GROUP = "origin-request-policy"
SERVICES = ["cloudfront"]

#: The form CloudFront documents for an origin request policy Id.
_POLICY_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _refused_create(ctx, cf, config: dict) -> tuple[str, str]:
    """The (code, message) CreateOriginRequestPolicy is refused with.

    An unexpected success registers the delete of what it made, then raises naming it.
    """
    try:
        made = cf.create_origin_request_policy(OriginRequestPolicyConfig=config)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    made_id = made["OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda pid=made_id: _drop_policy(cf, pid))
    raise AssertionError(f"expected a refusal, but the policy was created: {made['OriginRequestPolicy']!r}")


def _drop_policy(cf, policy_id: str) -> None:
    try:
        etag = cf.get_origin_request_policy(Id=policy_id)["ETag"]
        cf.delete_origin_request_policy(Id=policy_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginRequestPolicy":
            raise


def _config(name: str, headers: dict) -> dict:
    return {
        "Name": name,
        "Comment": "header exclusion list",
        "HeadersConfig": headers,
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": {"QueryStringBehavior": "none"},
    }


def _own_names(cf, wanted: set) -> set:
    """Names among ``wanted`` that ListOriginRequestPolicies(Type=custom) returns, every page read."""
    seen, marker = set(), None
    while True:
        kwargs = {"Type": "custom", "MaxItems": "100"}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_origin_request_policies(**kwargs)["OriginRequestPolicyList"]
        for item in page.get("Items", []):
            name = item["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Name"]
            if name in wanted:
                seen.add(name)
        marker = page.get("NextMarker")
        if not marker:
            return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An origin request policy whose HeaderBehavior is allExcept must name the headers it
    withholds: an empty exclusion list is refused and no policy is stored, while one name is accepted.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_OriginRequestPolicyHeadersConfig.html
    """
    cf = ctx.client("cloudfront")
    control_name = ctx.unique_name("sim2real-orp-hexc-ok-")
    refused_name = ctx.unique_name("sim2real-orp-hexc-empty-")

    created = cf.create_origin_request_policy(OriginRequestPolicyConfig=_config(
        control_name,
        {"HeaderBehavior": "allExcept", "Headers": {"Quantity": 1, "Items": ["x-trace-hint"]}},
    ))["OriginRequestPolicy"]
    control_id = created["Id"]
    ctx.on_cleanup(lambda pid=control_id: _drop_policy(cf, pid))
    assert re.fullmatch(_POLICY_ID, control_id), f"the accepted policy's Id is {control_id!r}"
    assert created["OriginRequestPolicyConfig"]["Name"] == control_name, (
        f"the accepted policy was created as {created['OriginRequestPolicyConfig']['Name']!r}"
    )
    stored = cf.get_origin_request_policy_config(Id=control_id)["OriginRequestPolicyConfig"]
    assert stored["HeadersConfig"] == {
        "HeaderBehavior": "allExcept", "Headers": {"Quantity": 1, "Items": ["x-trace-hint"]},
    }, f"the accepted exclusion list reads back as {stored['HeadersConfig']!r}"

    got = _refused_create(ctx, cf, _config(
        refused_name, {"HeaderBehavior": "allExcept", "Headers": {"Quantity": 0, "Items": []}},
    ))
    assert got == (
        "InvalidArgument",
        "The parameter Headers needs to have at least one item when HeaderBehavior is allExcept.",
    ), (
        f"an allExcept header behavior with no header names answered {got!r}"
    )

    listed: set = set()
    for _ in range(10):  # a listing may trail the create it reflects
        listed = _own_names(cf, {control_name, refused_name})
        if control_name in listed:
            break
        time.sleep(2)
    assert listed == {control_name}, (
        f"the custom policy listing holds {sorted(listed)!r} of this run's names; only the accepted "
        f"policy should exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
