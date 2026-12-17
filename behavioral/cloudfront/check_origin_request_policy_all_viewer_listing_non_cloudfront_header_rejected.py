"""origin-request-policy-all-viewer-listing-non-cloudfront-header-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-request-policy-all-viewer-listing-non-cloudfront-header-rejected"
GROUP = "origin-request-headers"
SERVICES = ["cloudfront"]

_BEHAVIOR = "allViewerAndWhitelistCloudFront"
_VIEWER_HEADER = "X-Viewer-Probe"
_CLOUDFRONT_HEADER = "CloudFront-Is-Desktop-Viewer"


def _error(fn):
    """``(code, message)`` of the refusal; an unexpected success raises."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the request was accepted, but a refusal was expected")


def _config(name, header):
    return {
        "Name": name, "Comment": "sim2real",
        "HeadersConfig": {"HeaderBehavior": _BEHAVIOR,
                          "Headers": {"Quantity": 1, "Items": [header]}},
        "CookiesConfig": {"CookieBehavior": "none"},
        "QueryStringsConfig": {"QueryStringBehavior": "none"},
    }


def _delete(cf, policy_id):
    try:
        etag = cf.get_origin_request_policy(Id=policy_id)["ETag"]
        cf.delete_origin_request_policy(Id=policy_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchOriginRequestPolicy":
            raise


def _custom_names(cf):
    names, marker = set(), None
    while True:
        kwargs = {"Type": "custom"}
        if marker:
            kwargs["Marker"] = marker
        page = cf.list_origin_request_policies(**kwargs)["OriginRequestPolicyList"]
        names |= {i["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Name"]
                  for i in page.get("Items", [])}
        marker = page.get("NextMarker")
        if not marker:
            return names


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """An origin request policy that forwards all viewer headers plus listed CloudFront headers
    refuses a list naming an ordinary viewer header, and accepts one naming a CloudFront header.

    Reference: https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_OriginRequestPolicyHeadersConfig.html
    """
    cf = ctx.client("cloudfront")

    refused_name = ctx.unique_name("sim2real-orp-")
    created = {}

    def create_refused():
        created["id"] = cf.create_origin_request_policy(
            OriginRequestPolicyConfig=_config(refused_name, _VIEWER_HEADER))[
            "OriginRequestPolicy"]["Id"]
        ctx.on_cleanup(lambda pid=created["id"]: _delete(cf, pid))

    code, message = _error(create_refused)
    assert code == "InvalidArgument", f"expected InvalidArgument, got {code!r}: {message!r}"
    # The template is static around the one header name it echoes from the request.
    head, tail = "The parameter Headers contains ", " that is not a valid CloudFront-* header."
    assert message.startswith(head) and message.endswith(tail), f"refusal message {message!r}"
    assert message[len(head):-len(tail)] == _VIEWER_HEADER, (
        f"refusal message names {message[len(head):-len(tail)]!r}, not {_VIEWER_HEADER!r}")

    # The legal neighbour: the same behavior listing a CloudFront header.
    ok_name = ctx.unique_name("sim2real-orp-")
    ok_id = cf.create_origin_request_policy(
        OriginRequestPolicyConfig=_config(ok_name, _CLOUDFRONT_HEADER))[
        "OriginRequestPolicy"]["Id"]
    ctx.on_cleanup(lambda: _delete(cf, ok_id))
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", ok_id), (
        f"origin request policy id shape: {ok_id!r}")
    headers = cf.get_origin_request_policy(Id=ok_id)["OriginRequestPolicy"][
        "OriginRequestPolicyConfig"]["HeadersConfig"]
    assert headers["HeaderBehavior"] == _BEHAVIOR and headers["Headers"]["Items"] == [
        _CLOUDFRONT_HEADER], f"accepted policy read back as {headers!r}"

    names = _custom_names(cf)
    for _ in range(10):  # a list after a create converges; read until the accepted one shows
        if ok_name in names:
            break
        time.sleep(2)
        names = _custom_names(cf)
    assert ok_name in names, f"the accepted policy {ok_name!r} is not listed"
    assert refused_name not in names, f"the refused policy {refused_name!r} was created"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
