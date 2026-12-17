"""viewer-host-header-forwarded-to-api-origin-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "viewer-host-header-forwarded-to-api-origin-rejected"
GROUP = "origin-headers"
SERVICES = ["apigateway", "cloudfront"]

_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_ALL_VIEWER = "216adef6-5c7f-47e4-b989-5492eafa07d3"
_ALL_VIEWER_EXCEPT_HOST = "b689b0a8-53d0-40ab-baf2-68738e2966ac"
_STAGE = "v1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ok, *, budget_s: float, what: str):
    """Read every 2 s until ``ok(result)``; past ``budget_s`` raise, quoting the last result."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"no {what} within {budget_s:.0f}s; last result {result!r}")
        time.sleep(2.0)


def _get(session, url: str):
    """One GET, its transport failure handed back as a value so a wait can read past it."""
    try:
        return session.get(url, timeout=30)
    except requests.RequestException as exc:
        return exc


def _answered(code: int):
    return lambda r: isinstance(r, requests.Response) and r.status_code == code


def _dist_state(cf, dist_id: str):
    r = cf.get_distribution(Id=dist_id)
    return r["Distribution"]["Status"], r["ETag"]


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable the distribution, wait for that to deploy, then delete it."""
    got = cf.get_distribution_config(Id=dist_id)
    cfg = got["DistributionConfig"]
    if cfg["Enabled"]:
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=got["ETag"], DistributionConfig=cfg)
    final = _wait_for(lambda: _dist_state(cf, dist_id), lambda s: s[0] == "Deployed",
                      budget_s=1500, what="deployed disabled distribution")
    cf.delete_distribution(Id=dist_id, IfMatch=final[1])


def _behavior(origin_id: str, request_policy: str, pattern: str | None = None) -> dict:
    out = {
        "TargetOriginId": origin_id,
        "ViewerProtocolPolicy": "https-only",
        "CachePolicyId": _CACHING_DISABLED,
        "OriginRequestPolicyId": request_policy,
        "Compress": False,
    }
    if pattern:
        out["PathPattern"] = pattern
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A behavior that forwards the viewer's Host header to an API Gateway origin gets the API's 403
    Forbidden, since the stage is found by host; the same origin behind a policy that drops Host
    serves the integration's body from a twin behavior on the same distribution.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html
    """
    apigw = ctx.client("apigateway")
    cf = ctx.client("cloudfront")

    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-hosthdr-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    proxy = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                                  pathPart="{proxy+}")
    apigw.put_method(restApiId=api_id, resourceId=proxy["id"], httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=proxy["id"], httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=proxy["id"], httpMethod="GET",
                              statusCode="200")
    served = {"hosted": "api"}
    apigw.put_integration_response(restApiId=api_id, resourceId=proxy["id"], httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps(served)})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    stage_url = ctx.api_url(api_id, _STAGE)
    session = requests.Session()
    session.verify = ctx.http_verify
    direct = _wait_for(lambda: _get(session, f"{stage_url}/direct"), _answered(200),
                       budget_s=120, what="200 from the stage itself")
    assert direct.json() == served, f"the stage served {direct.text[:200]!r}"

    config = {
        "CallerReference": ctx.unique_name("sim2real-xsvc-hosthdr-ref-"),
        "Comment": "viewer Host header against an API origin",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "rest-api",
            "DomainName": urlsplit(stage_url).hostname,
            "OriginPath": f"/{_STAGE}",
            "CustomHeaders": {"Quantity": 0},
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443,
                "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                "OriginReadTimeout": 30, "OriginKeepaliveTimeout": 5,
            },
        }]},
        "DefaultCacheBehavior": _behavior("rest-api", _ALL_VIEWER_EXCEPT_HOST),
        "CacheBehaviors": {"Quantity": 2, "Items": [
            _behavior("rest-api", _ALL_VIEWER_EXCEPT_HOST, "/host-dropped/*"),
            _behavior("rest-api", _ALL_VIEWER, "/viewer-host/*"),
        ]},
        "PriceClass": "PriceClass_100",
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_distribution(cf, dist_id), "NoSuchDistribution"))

    behaviors = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["CacheBehaviors"]["Items"]
    assert [(b["PathPattern"], b["OriginRequestPolicyId"]) for b in behaviors] == [
        ("/host-dropped/*", _ALL_VIEWER_EXCEPT_HOST), ("/viewer-host/*", _ALL_VIEWER),
    ], f"the cache behaviors read back as {behaviors!r}"

    _wait_for(lambda: _dist_state(cf, dist_id), lambda s: s[0] == "Deployed",
              budget_s=1200, what="deployed distribution")
    edge = ctx.endpoint_url(dist["DomainName"])

    # Control: the twin behavior drops Host, CloudFront sends the origin's own host, the stage serves.
    ok = _wait_for(lambda: _get(session, f"{edge}/host-dropped/x"), _answered(200),
                   budget_s=300, what="200 through the behavior that drops Host")
    assert ok.json() == served, f"the Host-dropping behavior served {ok.text[:200]!r}"

    # The one break: the viewer's Host (the distribution's name) reaches API Gateway.
    refused = _wait_for(lambda: _get(session, f"{edge}/viewer-host/x"),
                        lambda r: isinstance(r, requests.Response),
                        budget_s=60, what="HTTP answer through the Host-forwarding behavior")
    assert refused.status_code == 403, (
        f"forwarding the viewer Host to the API answered {refused.status_code}, expected 403; "
        f"body {refused.text[:200]!r}"
    )
    assert refused.json() == {"message": "Forbidden"}, (
        f"the refusal body was {refused.text[:200]!r}, not API Gateway's Forbidden message"
    )

    # The twin still serves afterwards: the 403 belongs to the forwarded Host header alone.
    again = _wait_for(lambda: _get(session, f"{edge}/host-dropped/y"), _answered(200),
                      budget_s=60, what="200 again through the behavior that drops Host")
    assert again.json() == served, f"the Host-dropping behavior served {again.text[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
