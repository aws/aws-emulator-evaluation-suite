"""origin-request-policy-cloudfront-headers-behavior-rejects-viewer-header."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-request-policy-cloudfront-headers-behavior-rejects-viewer-header"
GROUP = "validation"
SERVICES = ["cloudfront"]

_VIEWER_HEADER = "x-sim-tenant"
_CLOUDFRONT_HEADER = "CloudFront-Viewer-Country"


def _config(name: str, header: str) -> dict:
    return {
        "Name": name,
        "HeadersConfig": {
            "HeaderBehavior": "allViewerAndWhitelistCloudFront",
            "Headers": {"Quantity": 1, "Items": [header]},
        },
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": {"QueryStringBehavior": "none"},
    }


def _refused_create(ctx, cf, config: dict):
    """(code, message) CreateOriginRequestPolicy refuses with; an accepted policy is torn down and fails."""
    try:
        made = cf.create_origin_request_policy(OriginRequestPolicyConfig=config)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    policy_id = made["OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda pid=policy_id: _discard(cf, pid))
    raise AssertionError(f"expected a refusal, the policy was created: {made['OriginRequestPolicy']!r}")


def _discard(cf, policy_id: str) -> None:
    try:
        etag = cf.get_origin_request_policy(Id=policy_id)["ETag"]
        cf.delete_origin_request_policy(Id=policy_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginRequestPolicy":
            raise


def _custom_names(cf) -> set[str]:
    names, kwargs = set(), {"Type": "custom", "MaxItems": "100"}
    while True:
        page = cf.list_origin_request_policies(**kwargs)["OriginRequestPolicyList"]
        names.update(i["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Name"] for i in page.get("Items") or [])
        marker = page.get("NextMarker")
        if not marker:
            return names
        kwargs["Marker"] = marker


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """When the header behavior adds listed CloudFront headers to all viewer headers, each listed name
    must be a CloudFront-* header: one is accepted, a viewer header is refused and nothing is made.
    """
    cf = ctx.client("cloudfront")

    control_name = ctx.unique_name("sim2real-orp-cfh-ok")
    control = cf.create_origin_request_policy(OriginRequestPolicyConfig=_config(control_name, _CLOUDFRONT_HEADER))
    control_id = control["OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda pid=control_id: _discard(cf, pid))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", control_id), (
        f"control policy Id is not a lowercase UUID (length {len(control_id)})"
    )
    kept = cf.get_origin_request_policy_config(Id=control_id)["OriginRequestPolicyConfig"]["HeadersConfig"]
    assert kept["Headers"]["Items"] == [_CLOUDFRONT_HEADER], f"control policy stored headers {kept!r}"

    refused_name = ctx.unique_name("sim2real-orp-cfh-bad")
    got = _refused_create(ctx, cf, _config(refused_name, _VIEWER_HEADER))
    expected = ("InvalidArgument", f"The parameter Headers contains {_VIEWER_HEADER} that is not a valid CloudFront-* header.")
    assert got == expected, f"viewer header in the CloudFront-header list: got {got!r}, expected {expected!r}"

    names = _custom_names(cf)
    assert control_name in names, "the accepted control policy is missing from the custom listing"
    assert refused_name not in names, "the refused policy was created anyway"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
