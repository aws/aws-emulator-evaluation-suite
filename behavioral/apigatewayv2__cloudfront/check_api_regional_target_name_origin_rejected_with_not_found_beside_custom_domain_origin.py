"""api-regional-target-name-origin-rejected-with-not-found-beside-custom-domain-origin."""

from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "api-regional-target-name-origin-rejected-with-not-found-beside-custom-domain-origin"
GROUP = "origin-tls"
SERVICES = ["apigatewayv2", "cloudfront"]

_ZONE_TAG = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_LABEL = {"Key": "sim2real", "Value": CHECK}
_TOKEN_HEADER = "x-probe-token"
_DEPLOY_WAIT_S = 1500

_FUNCTION_SRC = """
import os

def handler(event, context):
    headers = event.get("headers") or {}
    if headers.get("x-probe-token") != os.environ["PROBE_TOKEN"]:
        return {"statusCode": 403, "headers": {"content-type": "text/plain"}, "body": "denied"}
    return {"statusCode": 200, "headers": {"content-type": "text/plain"},
            "body": "served " + event["rawPath"]}
"""


def _budget(ctx, cap_s):
    """cap_s, bounded by the run's remaining time with a floor, so a wait fails on its own terms."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _wait_for(ctx, read, done, *, cap_s, pause_s, what):
    """Read until done(value); raise naming the last value when the wait runs out."""
    limit = time.monotonic() + _budget(ctx, cap_s)
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= limit:
            raise AssertionError(f"{what}: still not reached; last read {value!r}")
        time.sleep(pause_s)


def _gone_on(*codes):
    """Wrap a delete so that only the resource's own not-found codes count as already gone."""

    def wrap(undo):
        def run_undo():
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in codes:
                    raise

        return run_undo

    return wrap


def _baseline_zone(route53):
    """(zone id, apex) of the public zone that carries the DNS baseline tag."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zid = zone["Id"].split("/")[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zid)
            if _ZONE_TAG in found["ResourceTagSet"]["Tags"]:
                return zid, zone["Name"].rstrip(".")
    raise AssertionError("missing DNS baseline: no public hosted zone carries the baseline tag")


def _apply(route53, zid, action, rrset):
    return route53.change_resource_record_sets(
        HostedZoneId=zid, ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": rrset}]}
    )["ChangeInfo"]["Id"]


def _synced(ctx, route53, change_id, what):
    _wait_for(ctx, lambda: route53.get_change(Id=change_id)["ChangeInfo"]["Status"],
              lambda s: s == "INSYNC", cap_s=300, pause_s=2, what=what)


def _release_certificate(ctx, acm, arn):
    """Delete the certificate once nothing uses it; a removed custom domain lets go late."""
    try:
        _wait_for(ctx, lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"]["InUseBy"],
                  lambda users: not users, cap_s=900, pause_s=2, what=f"users of {arn} released")
        acm.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_distribution(ctx, cf, dist_id):
    """Disable, wait for the disabled config to deploy, then delete; raise on anything else."""
    try:
        current = cf.get_distribution_config(Id=dist_id)
        config = current["DistributionConfig"]
        etag = current["ETag"]
        if config["Enabled"]:
            config["Enabled"] = False
            etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]
        _wait_for(ctx, lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
                  lambda s: s == "Deployed", cap_s=1500, pause_s=2,
                  what=f"disabled distribution {dist_id} deployed")
        cf.delete_distribution(Id=dist_id, IfMatch=etag)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _distribution(origin_host, label):
    origin_id = "api-origin"
    return {
        "CallerReference": uuid.uuid4().hex,
        "Comment": label,
        "Enabled": True,
        "PriceClass": "PriceClass_100",
        "Origins": {"Quantity": 1, "Items": [{
            "Id": origin_id,
            "DomainName": origin_host,
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": origin_id,
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {
                "QueryString": False,
                "Cookies": {"Forward": "none"},
                "Headers": {"Quantity": 1, "Items": [_TOKEN_HEADER]},
            },
            "MinTTL": 0, "DefaultTTL": 0, "MaxTTL": 0,
        },
    }


def _code_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", _FUNCTION_SRC)
    return buf.getvalue()


@tags(
    "axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
    "plane:data", "requires:dns-baseline",
)
def run(ctx) -> None:
    """A distribution whose HTTPS origin is an HTTP API's custom domain name serves the API's
    function; one whose origin is the domain's regional target name completes TLS but gets API
    Gateway's 404 Not Found, as that Host names no custom domain or API.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/http-502-bad-gateway.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-custom-domain-names.html
    """
    route53 = ctx.client("route53")
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    apigw = ctx.client("apigatewayv2")
    cf = ctx.client("cloudfront")
    sts = ctx.client("sts")

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    zid, apex = _baseline_zone(route53)
    name = f"sim2real{uuid.uuid4().hex[:8]}.{apex}"
    token = uuid.uuid4().hex

    # Certificate for the custom domain, validated through the baseline zone.
    cert_arn = acm.request_certificate(DomainName=name, ValidationMethod="DNS", Tags=[_LABEL])[
        "CertificateArn"
    ]
    assert cert_arn.startswith(f"arn:{partition}:acm:{ctx.region}:"), (
        f"RequestCertificate returned an ARN of an unexpected shape: {cert_arn!r}"
    )
    ctx.on_cleanup(lambda: _release_certificate(ctx, acm, cert_arn))
    option = _wait_for(
        ctx,
        lambda: (acm.describe_certificate(CertificateArn=cert_arn)["Certificate"]
                 .get("DomainValidationOptions") or [{}])[0],
        lambda o: "ResourceRecord" in o, cap_s=180, pause_s=2,
        what="ACM publishing the validation record",
    )
    challenge = option["ResourceRecord"]
    challenge_rrset = {"Name": challenge["Name"], "Type": challenge["Type"], "TTL": 60,
                       "ResourceRecords": [{"Value": challenge["Value"]}]}
    _apply(route53, zid, "UPSERT", challenge_rrset)
    ctx.on_cleanup(_gone_on("InvalidChangeBatch")(
        lambda: _apply(route53, zid, "DELETE", challenge_rrset)))
    cert = _wait_for(
        ctx, lambda: acm.describe_certificate(CertificateArn=cert_arn)["Certificate"],
        lambda c: c["Status"] != "PENDING_VALIDATION", cap_s=900, pause_s=2,
        what=f"certificate for {name!r} validated",
    )
    assert cert["Status"] == "ISSUED", (
        f"a DNS-validated certificate whose record is published must issue; got "
        f"{cert['Status']!r} ({cert.get('FailureReason')!r})"
    )

    # The API's function: answers 200 only to a request carrying the run's token.
    role = ctx.unique_name("sim2real-xsvc-cfapi-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_gone_on("NoSuchEntity")(lambda: iam.delete_role(RoleName=role)))
    fn = ctx.unique_name("sim2real-xsvc-cfapi-")
    created = None
    for attempt in range(8):
        try:
            created = lam.create_function(
                FunctionName=fn, Runtime="python3.12", Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _code_zip()}, Timeout=10,
                Environment={"Variables": {"PROBE_TOKEN": token}}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
    ctx.on_cleanup(_gone_on("ResourceNotFoundException")(
        lambda: lam.delete_function(FunctionName=fn)))
    fn_arn = created["FunctionArn"]
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    api = apigw.create_api(Name=fn, ProtocolType="HTTP", Target=fn_arn, Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    assert api_id.isalnum() and len(api_id) == 10, f"ApiId has an unexpected shape: {api_id!r}"
    ctx.on_cleanup(_gone_on("NotFoundException")(lambda: apigw.delete_api(ApiId=api_id)))
    lam.add_permission(
        FunctionName=fn, StatementId="http-api", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/*",
    )

    domain = apigw.create_domain_name(
        DomainName=name,
        DomainNameConfigurations=[{"CertificateArn": cert_arn, "EndpointType": "REGIONAL",
                                   "SecurityPolicy": "TLS_1_2"}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_gone_on("NotFoundException")(lambda: apigw.delete_domain_name(DomainName=name)))
    mapping_id = apigw.create_api_mapping(DomainName=name, ApiId=api_id, Stage="$default")[
        "ApiMappingId"
    ]
    assert mapping_id.isalnum(), f"ApiMappingId has an unexpected shape: {mapping_id!r}"
    ctx.on_cleanup(_gone_on("NotFoundException")(
        lambda: apigw.delete_api_mapping(DomainName=name, ApiMappingId=mapping_id)))
    target = _wait_for(
        ctx, lambda: apigw.get_domain_name(DomainName=name)["DomainNameConfigurations"][0],
        lambda c: c.get("DomainNameStatus") == "AVAILABLE", cap_s=600, pause_s=2,
        what=f"custom domain {name!r} available",
    )
    regional_host = target["ApiGatewayDomainName"]
    assert regional_host == domain["DomainNameConfigurations"][0]["ApiGatewayDomainName"], (
        f"the regional target name changed between create and read: {regional_host!r}"
    )
    labels = regional_host.split(".")
    assert labels[0].startswith("d-") and labels[1:3] == ["execute-api", ctx.region], (
        f"ApiGatewayDomainName has an unexpected shape: {regional_host!r}"
    )

    alias_rrset = {"Name": name, "Type": "A", "AliasTarget": {
        "HostedZoneId": target["HostedZoneId"], "DNSName": regional_host,
        "EvaluateTargetHealth": False}}
    alias_change = _apply(route53, zid, "UPSERT", alias_rrset)
    ctx.on_cleanup(_gone_on("InvalidChangeBatch")(
        lambda: _apply(route53, zid, "DELETE", alias_rrset)))
    _synced(ctx, route53, alias_change, f"alias record for {name!r}")

    by_name = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution(name, ctx.unique_name("sim2real-xsvc-cfapi-")),
        "Tags": {"Items": [_LABEL]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _remove_distribution(ctx, cf, by_name["Id"]))
    by_target = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": _distribution(regional_host, ctx.unique_name("sim2real-xsvc-cfapi-")),
        "Tags": {"Items": [_LABEL]},
    })["Distribution"]
    ctx.on_cleanup(lambda: _remove_distribution(ctx, cf, by_target["Id"]))
    for dist in (by_name, by_target):
        assert re.fullmatch(r"E[A-Z0-9]{12,13}", dist["Id"]), (
            f"distribution Id has an unexpected shape: {dist['Id']!r}"
        )
        _wait_for(ctx, lambda d=dist: cf.get_distribution(Id=d["Id"])["Distribution"]["Status"],
                  lambda s: s == "Deployed", cap_s=_DEPLOY_WAIT_S, pause_s=2,
                  what=f"distribution {dist['Id']} deployed")

    def viewer_get(dist, with_token):
        url = ctx.endpoint_url(dist["DomainName"], scheme="https") + "/probe"
        headers = {_TOKEN_HEADER: token} if with_token else {}
        return requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)

    served = _wait_for(ctx, lambda: viewer_get(by_name, True), lambda r: r.status_code == 200,
                       cap_s=600, pause_s=2, what="the custom-domain origin serving the API")
    assert served.text == "served /probe", (
        f"through the custom-domain origin the function must see path /probe; got {served.text!r}"
    )

    # The same distribution without the token reaches the function and gets its refusal.
    refused = viewer_get(by_name, False)
    assert (refused.status_code, refused.text) == (403, "denied"), (
        f"without the token the function must answer 403 'denied'; got "
        f"{refused.status_code} {refused.text[:200]!r}"
    )

    # The regional target name answers with the default execute-api certificate, which matches
    # the origin name, so TLS succeeds and API Gateway refuses the unmapped Host.
    for _ in range(3):
        unmapped = viewer_get(by_target, True)
        assert (unmapped.status_code, unmapped.text) == (404, '{"message":"Not Found"}'), (
            f"an origin named by the regional target name must get API Gateway's 404 Not Found; "
            f"got {unmapped.status_code} {unmapped.text[:200]!r}"
        )
        assert unmapped.headers.get("Content-Type", "").startswith("application/json"), (
            f"the 404 must be API Gateway's JSON answer; Content-Type was "
            f"{unmapped.headers.get('Content-Type')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
