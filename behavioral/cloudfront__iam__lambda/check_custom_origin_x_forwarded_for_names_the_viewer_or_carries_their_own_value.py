"""custom-origin-x-forwarded-for-names-the-viewer-or-carries-their-own-value."""
from __future__ import annotations

import io
import ipaddress
import json
import time
import urllib.parse
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-origin-x-forwarded-for-names-the-viewer-or-carries-their-own-value"
GROUP = "client-ip-forwarding"
SERVICES = ["cloudfront", "iam", "lambda"]

#: Prefix that classifies a failure as an unimplemented data plane.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

#: Managed CachingDisabled: every request must reach the origin, so neither leg can be answered
#: out of the other's cache entry.
MANAGED_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

#: The origin request policy CloudFront documents for a Lambda function URL origin: forwarding the
#: viewer's Host header would break the sigv4 signature the OAC computes, but every other viewer
#: header, X-Forwarded-For included, still needs to reach the origin.
_ALL_VIEWER_EXCEPT_HOST = "Managed-AllViewerExceptHostHeader"

_TAG_SET = [{"Key": "sim2real", "Value": "behavioral"}]

#: A TEST-NET-3 (RFC 5737) address the viewer claims as a prior hop; never a real one.
_VIEWER_CLAIMED_HOP = "203.0.113.77"

#: The origin echoes back the marker it was given and the headers it saw, which is what turns "the
#: CDN answered 200" into "the request reached the customer's code through CloudFront, carrying the
#: header CloudFront attached".
_FUNCTION_SOURCE = '''\
import json
import os


def handler(event, context):
    headers = event.get("headers") or {}
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({
            "marker": os.environ["SIM2REAL_MARKER"],
            "headers": headers,
        }),
    }
'''


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Bounded retry that RAISES on timeout — never returns its last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {description} after {timeout_s}s (last: {last!r})")


def _wait_distribution_deployed(cf, dist_id, *, timeout_s=900.0, interval_s=10.0) -> None:
    """Poll GetDistribution until Status == 'Deployed'."""
    _poll_until(
        lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
        lambda s: s == "Deployed", timeout_s=timeout_s, interval_s=interval_s,
        description=f"distribution {dist_id} to reach Deployed",
    )


def _disable_and_delete_distribution(cf, dist_id) -> None:
    """Disable, wait for that change to deploy, then delete."""
    cfg_resp = cf.get_distribution_config(Id=dist_id)
    cfg = cfg_resp["DistributionConfig"]
    etag = cfg_resp["ETag"]
    if cfg.get("Enabled"):
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig={
            **cfg, "Enabled": False,
        })["ETag"]
    _wait_distribution_deployed(cf, dist_id)
    etag = cf.get_distribution(Id=dist_id)["ETag"]
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _delete_with_etag(get_fn, delete_fn, resource_id) -> None:
    delete_fn(Id=resource_id, IfMatch=get_fn(Id=resource_id)["ETag"])


def _zip_source(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return buf.getvalue()


def _managed_origin_request_policy_id(cf, name: str) -> str:
    """Resolve a managed origin request policy id by name from the target's own catalogue."""
    marker = None
    while True:
        kwargs = {"Type": "managed", "MaxItems": "100"}
        if marker is not None:
            kwargs["Marker"] = marker
        page = cf.list_origin_request_policies(**kwargs)["OriginRequestPolicyList"]
        for item in page["Items"]:
            if item["OriginRequestPolicy"]["OriginRequestPolicyConfig"]["Name"] == name:
                return item["OriginRequestPolicy"]["Id"]
        marker = page.get("NextMarker")
        if marker is None:
            raise AssertionError(
                f"the managed origin request policy {name!r} is required for a Lambda function URL "
                f"origin (the Host header must not be forwarded) and the target's managed catalogue "
                f"does not list it"
            )


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
    "cap:c3",
)
def run(ctx) -> None:
    """A viewer request with no X-Forwarded-For reaches a custom origin carrying exactly one IP
    address in it; a viewer-supplied X-Forwarded-For reaches it unchanged, as the viewer sent it.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/RequestAndResponseBehaviorCustomOrigin.html
    """
    cf = ctx.client("cloudfront")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    marker = ctx.unique_name("sim2real-behav-cfxff-marker-")

    role_name = ctx.unique_name("sim2real-behav-cfxff-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Description="sim2real lambda function URL behind CloudFront, echoing viewer headers",
        Tags=_TAG_SET,
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role_name))

    function_name = ctx.unique_name("sim2real-behav-cfxff-fn-")

    def create_function():
        """Create the function, tolerating ONLY the IAM propagation error."""
        try:
            return lam.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip_source(_FUNCTION_SOURCE)},
                Timeout=10,
                Environment={"Variables": {"SIM2REAL_MARKER": marker}},
                Tags={t["Key"]: t["Value"] for t in _TAG_SET},
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code != "InvalidParameterValueException":
                raise
            # A freshly created role is not yet assumable by Lambda; every other code is real.
            return None

    created = _poll_until(
        create_function, lambda r: r is not None, timeout_s=180.0, interval_s=10.0,
        description=f"CreateFunction to accept the freshly created role {role_name}",
    )
    ctx.on_cleanup(lambda: ctx.client("lambda").delete_function(FunctionName=function_name))
    _poll_until(
        lambda: lam.get_function_configuration(FunctionName=function_name)["State"],
        lambda state: state == "Active",
        timeout_s=180.0, interval_s=5.0,
        description=f"lambda function {function_name} to become Active before it can be invoked",
    )

    function_url = lam.create_function_url_config(
        FunctionName=function_name, AuthType="AWS_IAM")["FunctionUrl"]
    ctx.on_cleanup(lambda: ctx.client("lambda").delete_function_url_config(
        FunctionName=function_name))
    origin_host = urllib.parse.urlparse(function_url).netloc
    assert origin_host != "", (
        f"CreateFunctionUrlConfig must return an absolute https URL to use as an origin domain, got "
        f"{function_url!r}"
    )

    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": ctx.unique_name("sim2real-behav-cfxff-oac-"),
        "OriginAccessControlOriginType": "lambda",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]
    ctx.on_cleanup(lambda: _delete_with_etag(cf.get_origin_access_control,
                                             cf.delete_origin_access_control, oac_id))

    orp_id = _managed_origin_request_policy_id(cf, _ALL_VIEWER_EXCEPT_HOST)

    dist = cf.create_distribution(DistributionConfig={
        "CallerReference": ctx.unique_name("sim2real-behav-cfxff-cr-"),
        "Comment": "sim2real custom origin x-forwarded-for",
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "lambdaurl",
            "DomainName": origin_host,
            "CustomOriginConfig": {
                "HTTPPort": 80,
                "HTTPSPort": 443,
                "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                "OriginReadTimeout": 30,
                "OriginKeepaliveTimeout": 5,
            },
            "OriginAccessControlId": oac_id,
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "lambdaurl",
            "ViewerProtocolPolicy": "allow-all",
            "CachePolicyId": MANAGED_CACHING_DISABLED,
            # Without this the viewer's Host header would reach the origin and invalidate the sigv4
            # signature the OAC computes over the function URL's own host.
            "OriginRequestPolicyId": orp_id,
        },
    })["Distribution"]
    dist_id = dist["Id"]
    # Registered before anything else can raise: the id is server-minted.
    ctx.on_cleanup(lambda: _disable_and_delete_distribution(cf, dist_id))
    domain = dist["DomainName"]
    cf.tag_resource(Resource=dist["ARN"], Tags={"Items": _TAG_SET})

    lam.add_permission(
        FunctionName=function_name,
        StatementId="sim2real-allow-cloudfront-oac-url",
        Action="lambda:InvokeFunctionUrl",
        Principal="cloudfront.amazonaws.com",
        SourceArn=dist["ARN"],
        FunctionUrlAuthType="AWS_IAM",
    )
    lam.add_permission(
        FunctionName=function_name,
        StatementId="sim2real-allow-cloudfront-oac-fn",
        Action="lambda:InvokeFunction",
        Principal="cloudfront.amazonaws.com",
        SourceArn=dist["ARN"],
    )

    _wait_distribution_deployed(cf, dist_id)

    session = requests.Session()
    cdn_url, route_headers = ctx.endpoint_route(f"{domain}/")
    session.headers.update(route_headers)

    def cdn_get(extra_headers=None):
        try:
            return session.get(cdn_url, timeout=20, headers=extra_headers or {})
        except requests.RequestException as exc:  # transport only, during edge propagation
            return exc

    try:
        first = _poll_until(
            cdn_get,
            lambda r: isinstance(r, requests.Response) and r.status_code == 200,
            timeout_s=240.0, interval_s=5.0,
            description="200 through the distribution for the lambda function URL origin",
        )
    except AssertionError as exc:
        last = cdn_get()
        detail = (
            f"status={last.status_code} body={last.text[:500]!r}"
            if isinstance(last, requests.Response)
            else repr(last)
        )
        raise AssertionError(f"{DATAPLANE_MARKER}: {exc} | last probe: {detail}") from exc

    payload1 = json.loads(first.text)
    assert payload1["marker"] == marker, (
        f"the origin must be the function this run created, identified by the marker it was given: "
        f"expected {marker!r}, got {payload1['marker']!r}"
    )
    headers1 = payload1["headers"]
    assert "x-amz-cf-id" in headers1, (
        f"the invocation must have arrived through CloudFront, which adds x-amz-cf-id to the origin "
        f"request; the function saw {sorted(headers1)!r}"
    )
    xff1 = headers1.get("x-forwarded-for")
    assert xff1 is not None, (
        f"a viewer request with no X-Forwarded-For must still reach the origin with one added by "
        f"CloudFront; the function saw {sorted(headers1)!r}"
    )
    assert "," not in xff1, (
        f"with no viewer-supplied X-Forwarded-For the origin must see exactly one address, not a "
        f"chain: got {xff1!r}"
    )
    viewer_address = ipaddress.ip_address(xff1.strip())  # raises ValueError if not an address
    assert not viewer_address.is_unspecified, (
        f"CloudFront reported the viewer's own address as {xff1!r}, which cannot be unspecified"
    )

    second = cdn_get(extra_headers={"X-Forwarded-For": _VIEWER_CLAIMED_HOP})
    assert isinstance(second, requests.Response) and second.status_code == 200, (
        f"the second viewer request, carrying its own X-Forwarded-For, must also reach the origin: "
        f"got {second!r}"
    )
    payload2 = json.loads(second.text)
    assert payload2["marker"] == marker, (
        f"expected the same marker {marker!r} on the second leg, got {payload2['marker']!r}"
    )
    xff2 = payload2["headers"].get("x-forwarded-for")
    assert xff2 == _VIEWER_CLAIMED_HOP, (
        f"a viewer-supplied X-Forwarded-For of {_VIEWER_CLAIMED_HOP!r} must reach this custom "
        f"origin as the viewer sent it: expected {_VIEWER_CLAIMED_HOP!r}, got {xff2!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
