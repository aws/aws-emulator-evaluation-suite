"""origin-custom-header-api-key-unlocks-key-required-method."""
from __future__ import annotations

import json
import secrets
import time
from urllib.parse import urlsplit

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "origin-custom-header-api-key-unlocks-key-required-method"
GROUP = "origin-headers"
SERVICES = ["apigateway", "cloudfront"]

_NO_CACHE = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
_STAGE = "prod"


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


def _until(read, ok, *, budget_s: float, what: str):
    """Repeat ``read`` every 2 s until ``ok`` holds for its result; raise with the last one."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; last read {got!r}")
        time.sleep(2.0)


def _fetch(session, url: str, headers: dict | None = None):
    """A GET whose transport failure comes back as the exception, so a poll can read past it."""
    try:
        return session.get(url, headers=headers or {}, timeout=30)
    except requests.RequestException as exc:
        return exc


def _is_status(code: int):
    return lambda r: isinstance(r, requests.Response) and r.status_code == code


def _deployed(cf, dist_id: str):
    got = cf.get_distribution(Id=dist_id)
    return got["Distribution"]["Status"], got["ETag"]


def _remove_distribution(cf, dist_id: str) -> None:
    """Disable, wait for the disabled config to deploy, then delete."""
    current = cf.get_distribution_config(Id=dist_id)
    cfg = current["DistributionConfig"]
    if cfg["Enabled"]:
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=current["ETag"], DistributionConfig=cfg)
    state = _until(lambda: _deployed(cf, dist_id), lambda s: s[0] == "Deployed",
                   budget_s=1500, what="the disabled distribution to finish deploying")
    cf.delete_distribution(Id=dist_id, IfMatch=state[1])


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An API key CloudFront adds as an origin custom header satisfies a method that requires one:
    the viewer gets the integration's body without a key, while the stage refuses it with 403, and
    disabling the key turns the edge answer into the API's 403 until it is enabled again.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-usage-plans.html
    """
    apigw = ctx.client("apigateway")
    cf = ctx.client("cloudfront")

    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-keyhdr-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        apiKeySource="HEADER",
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))
    res = apigw.create_resource(restApiId=api_id, parentId=api["rootResourceId"], pathPart="{proxy+}")
    apigw.put_method(restApiId=api_id, resourceId=res["id"], httpMethod="GET",
                     authorizationType="NONE", apiKeyRequired=True)
    apigw.put_integration(restApiId=api_id, resourceId=res["id"], httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res["id"], httpMethod="GET",
                              statusCode="200")
    body = {"keyed": True}
    apigw.put_integration_response(restApiId=api_id, resourceId=res["id"], httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps(body)})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    key_value = secrets.token_hex(20)
    key = apigw.create_api_key(name=ctx.unique_name("sim2real-xsvc-keyhdr-k-"), enabled=True,
                               value=key_value, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api_key(apiKey=key["id"]), "NotFoundException"))
    plan = apigw.create_usage_plan(name=ctx.unique_name("sim2real-xsvc-keyhdr-p-"),
                                   apiStages=[{"apiId": api_id, "stage": _STAGE}],
                                   tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: _drop_plan(apigw, plan["id"], api_id), "NotFoundException"))
    apigw.create_usage_plan_key(usagePlanId=plan["id"], keyId=key["id"], keyType="API_KEY")
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_usage_plan_key(usagePlanId=plan["id"], keyId=key["id"]),
        "NotFoundException"))

    stage_url = ctx.api_url(api_id, _STAGE)
    session = requests.Session()
    session.verify = ctx.http_verify

    # The stage itself answers only a caller that sends the key.
    with_key = _until(lambda: _fetch(session, f"{stage_url}/direct", {"x-api-key": key_value}),
                      _is_status(200), budget_s=120, what="the stage to serve a keyed request")
    assert with_key.json() == body, f"the keyed direct request served {with_key.text[:200]!r}"
    keyless = _fetch(session, f"{stage_url}/direct")
    assert isinstance(keyless, requests.Response) and keyless.status_code == 403, (
        f"a keyless request to the stage must be refused with 403, got {keyless!r}"
    )
    assert keyless.json() == {"message": "Forbidden"}, (
        f"the keyless refusal body was {keyless.text[:200]!r}"
    )

    origin_host = urlsplit(stage_url).hostname
    config = {
        "CallerReference": ctx.unique_name("sim2real-xsvc-keyhdr-ref-"),
        "Comment": "origin custom header carries an API key",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "keyed-api",
            "DomainName": origin_host,
            "OriginPath": f"/{_STAGE}",
            "CustomHeaders": {"Quantity": 1, "Items": [
                {"HeaderName": "x-api-key", "HeaderValue": key_value},
            ]},
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443,
                "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                "OriginReadTimeout": 30, "OriginKeepaliveTimeout": 5,
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "keyed-api",
            "ViewerProtocolPolicy": "https-only",
            "CachePolicyId": _NO_CACHE,
            "Compress": False,
        },
        "PriceClass": "PriceClass_100",
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True},
    }
    dist = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": config,
        "Tags": {"Items": [{"Key": "sim2real", "Value": CHECK}]},
    })["Distribution"]
    dist_id = dist["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_distribution(cf, dist_id), "NoSuchDistribution"))

    saved = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["Origins"]["Items"][0]
    assert saved["CustomHeaders"]["Items"] == [{"HeaderName": "x-api-key", "HeaderValue": key_value}], (
        f"the origin's custom headers read back as {len(saved['CustomHeaders'].get('Items', []))} "
        "entries, not the one x-api-key header with the key's value"
    )

    _until(lambda: _deployed(cf, dist_id), lambda s: s[0] == "Deployed",
           budget_s=1200, what="the distribution to deploy")
    edge = ctx.endpoint_url(dist["DomainName"])

    # A viewer that sends no key is served: CloudFront supplied it to the origin.
    viewer = _until(lambda: _fetch(session, f"{edge}/through-edge"), _is_status(200),
                    budget_s=300, what="a 200 through the distribution")
    assert viewer.json() == body, f"the distribution served {viewer.text[:200]!r}"

    # With the key disabled, the same edge request now carries the API's own 403.
    apigw.update_api_key(apiKey=key["id"], patchOperations=[
        {"op": "replace", "path": "/enabled", "value": "false"}])
    denied = _until(lambda: _fetch(session, f"{edge}/through-edge"), _is_status(403),
                    budget_s=180, what="the edge request to be refused once the key is disabled")
    assert denied.json() == {"message": "Forbidden"}, (
        f"the refusal through the distribution was {denied.text[:200]!r}, not the API's own body"
    )

    # Re-enabled, the key serves the same edge request again: the 403 came from the disabled key alone.
    apigw.update_api_key(apiKey=key["id"], patchOperations=[
        {"op": "replace", "path": "/enabled", "value": "true"}])
    restored = _until(lambda: _fetch(session, f"{edge}/through-edge"), _is_status(200),
                      budget_s=180, what="the edge request to be served once the key is re-enabled")
    assert restored.json() == body, f"the re-enabled key's edge request served {restored.text[:200]!r}"


def _drop_plan(apigw, plan_id: str, api_id: str) -> None:
    """Detach the stage from the usage plan, then delete the plan."""
    apigw.update_usage_plan(usagePlanId=plan_id, patchOperations=[
        {"op": "remove", "path": "/apiStages", "value": f"{api_id}:{_STAGE}"}])
    apigw.delete_usage_plan(usagePlanId=plan_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
