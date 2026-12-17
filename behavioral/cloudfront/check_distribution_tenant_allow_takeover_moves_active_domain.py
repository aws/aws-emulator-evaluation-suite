"""distribution-tenant-allow-takeover-moves-active-domain."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "distribution-tenant-allow-takeover-moves-active-domain"
GROUP = "domains"
SERVICES = ["cloudfront"]

_ZONE_MARK = {"Key": "sim2real-infra-dns-baseline", "Value": "true"}
_LABEL = {"Key": "sim2real", "Value": CHECK}
#: AWS managed cache policy "CachingDisabled".
_NO_CACHE_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#: Every viewer request is answered 403 at the edge, so the test names serve nothing.
_DENY_ALL_JS = (
    "function handler(event) {\n"
    "  return { statusCode: 403, statusDescription: 'Forbidden' };\n"
    "}\n"
)
_TENANT_ID = re.compile(r"^dt_[A-Za-z0-9]+$")
_GROUP_ID = re.compile(r"^cg_[A-Za-z0-9]+$")
_DIST_ID = re.compile(r"^E[A-Z0-9]+$")
_ROUTE_HOST = re.compile(r"^[a-z0-9]+(\.[a-z0-9-]+)+$")
_CERT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:us-east-1:\d{12}:certificate/[0-9a-f-]{36}$")


def _wait_s(ctx, cap_s: float) -> float:
    """cap_s, cut to what the runner has left less a margin, never under 20 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(20.0, min(cap_s, left - 10.0))


def _until(ctx, read, done, *, cap_s: float, what: str, pause_s: float = 2.0, max_pause_s: float = 20.0):
    """Re-run read() until done(value); return that value, or fail quoting the last one."""
    limit = time.monotonic() + _wait_s(ctx, cap_s)
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= limit:
            raise AssertionError(f"{what}: still not reached; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(max_pause_s, pause_s * 1.5)


def _gone_on(undo, *missing: str):
    """A teardown running undo(); only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _baseline_zone(route53) -> tuple[str, str]:
    """(apex, hosted zone id) of the public zone tagged as the account's DNS baseline."""
    for page in route53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Config"].get("PrivateZone"):
                continue
            zone_id = zone["Id"].rsplit("/", 1)[-1]
            found = route53.list_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id)
            if _ZONE_MARK in found["ResourceTagSet"]["Tags"]:
                return zone["Name"].rstrip("."), zone_id
    raise AssertionError(
        "missing DNS baseline: no public hosted zone carries the baseline tag, so there is no "
        "delegated domain to put tenants on"
    )


def _record(route53, zone_id: str, action: str, name: str, rtype: str, value: str) -> None:
    """Apply one record change and wait until Route 53 reports it INSYNC."""
    change = route53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": {
            "Name": name, "Type": rtype, "TTL": 60, "ResourceRecords": [{"Value": value}],
        }}]},
    )["ChangeInfo"]["Id"]
    for _ in range(60):
        if route53.get_change(Id=change)["ChangeInfo"]["Status"] == "INSYNC":
            return
        time.sleep(2)
    raise AssertionError(f"Route 53 change {action} {rtype} {name} never reached INSYNC")


def _issued_cert(ctx, acm, route53, zone_id: str, names: list[str]) -> str:
    """ARN of a DNS-validated public certificate for names, ISSUED; its validation records
    and the certificate itself are deleted in cleanup."""
    arn = acm.request_certificate(
        DomainName=names[0], SubjectAlternativeNames=names, ValidationMethod="DNS",
        Tags=[_LABEL],
    )["CertificateArn"]
    assert _CERT_ARN.match(arn), f"RequestCertificate returned an ARN of unexpected form: {arn!r}"
    ctx.on_cleanup(lambda: _drop_cert(ctx, acm, arn))
    options = _until(
        ctx, lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"].get("DomainValidationOptions", []),
        lambda opts: len(opts) == len(names) and all("ResourceRecord" in o for o in opts),
        cap_s=180, what="ACM publishing one DNS validation record per name",
    )
    for rr in {(o["ResourceRecord"]["Name"], o["ResourceRecord"]["Value"]) for o in options}:
        _record(route53, zone_id, "UPSERT", rr[0], "CNAME", rr[1])
        ctx.on_cleanup(_gone_on(
            lambda rr=rr: _record(route53, zone_id, "DELETE", rr[0], "CNAME", rr[1]),
            "InvalidChangeBatch",
        ))
    cert = _until(
        ctx, lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"],
        lambda c: c["Status"] != "PENDING_VALIDATION", cap_s=1200,
        what="the certificate leaving PENDING_VALIDATION",
    )
    assert cert["Status"] == "ISSUED", (
        f"a certificate whose DNS validation records are published should be ISSUED, got "
        f"{cert['Status']!r} ({cert.get('FailureReason')!r})"
    )
    return arn


def _drop_cert(ctx, acm, arn: str) -> None:
    """Delete the certificate once no CloudFront resource still lists it as in use."""
    try:
        _until(
            ctx, lambda: acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy", []),
            lambda users: not users, cap_s=1200, what=f"certificate {arn} released",
        )
        acm.delete_certificate(CertificateArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_function(ctx, cf, name: str) -> None:
    """Delete the edge function; a deleted distribution releases it a while later."""
    for attempt in range(10):
        try:
            etag = cf.describe_function(Name=name)["ETag"]
            cf.delete_function(Name=name, IfMatch=etag)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchFunctionExists":
                return
            if code != "FunctionInUse" or attempt == 9:
                raise
            time.sleep(min(120, 10 * 2 ** attempt))


def _drop_tenant(ctx, cf, tenant_id: str) -> None:
    """Disable the tenant, let that deploy, delete it and read it gone."""
    try:
        got = cf.get_distribution_tenant(Identifier=tenant_id)
        tenant = got["DistributionTenant"]
        if tenant["Enabled"]:
            cf.update_distribution_tenant(Id=tenant_id, IfMatch=got["ETag"], Enabled=False)
        settled = _until(
            ctx, lambda: cf.get_distribution_tenant(Identifier=tenant_id),
            lambda r: r["DistributionTenant"]["Status"] == "Deployed", cap_s=1500,
            what=f"tenant {tenant_id} deployed before its delete",
        )
        cf.delete_distribution_tenant(Id=tenant_id, IfMatch=settled["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise
    _until(ctx, lambda: _tenant_exists(cf, tenant_id), lambda alive: not alive, cap_s=600,
           what=f"tenant {tenant_id} reading as deleted")


def _tenant_exists(cf, tenant_id: str) -> bool:
    try:
        cf.get_distribution_tenant(Identifier=tenant_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "EntityNotFound":
            return False
        raise
    return True


def _drop_distribution(ctx, cf, dist_id: str) -> None:
    """Disable the distribution, let that deploy, delete it and read it gone."""
    try:
        cfg = cf.get_distribution_config(Id=dist_id)
        if cfg["DistributionConfig"]["Enabled"]:
            cfg["DistributionConfig"]["Enabled"] = False
            cf.update_distribution(Id=dist_id, IfMatch=cfg["ETag"], DistributionConfig=cfg["DistributionConfig"])
        settled = _until(
            ctx, lambda: cf.get_distribution(Id=dist_id),
            lambda r: r["Distribution"]["Status"] == "Deployed", cap_s=1500,
            what=f"distribution {dist_id} deployed disabled",
        )
        cf.delete_distribution(Id=dist_id, IfMatch=settled["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchDistribution":
            raise


def _drop_connection_group(ctx, cf, group_id: str) -> None:
    """Disable the connection group, let that deploy, then delete it."""
    try:
        got = cf.get_connection_group(Identifier=group_id)
        if got["ConnectionGroup"]["Enabled"]:
            cf.update_connection_group(Id=group_id, IfMatch=got["ETag"], Enabled=False)
        settled = _until(
            ctx, lambda: cf.get_connection_group(Identifier=group_id),
            lambda r: r["ConnectionGroup"]["Status"] == "Deployed", cap_s=1500,
            what=f"connection group {group_id} deployed disabled",
        )
        cf.delete_connection_group(Id=group_id, IfMatch=settled["ETag"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "EntityNotFound":
            raise


def _domain_state(cf, tenant_id: str, domain: str):
    """The Status of domain on the tenant, or None when the tenant does not list it."""
    domains = cf.get_distribution_tenant(Identifier=tenant_id)["DistributionTenant"].get("Domains", [])
    return next((d.get("Status") for d in domains if d["Domain"] == domain), None)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control", "requires:dns-baseline")
def run(ctx) -> None:
    """With OnDomainTakeover allow and the name's CNAME on the connection group, a new tenant takes
    a domain active on another tenant: the domain lookup then returns the new tenant and the
    previous holder no longer lists the domain.
    """
    cf = ctx.client("cloudfront")
    route53 = ctx.client("route53")
    s3 = ctx.client("s3")
    # CloudFront takes viewer certificates only from ACM in us-east-1.
    acm = ctx.client("acm", region="us-east-1")

    apex, zone_id = _baseline_zone(route53)
    moved = f"{ctx.unique_name('sim2real')[:16]}.{apex}"

    bucket = ctx.unique_name("sim2real-cfmove-origin-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_gone_on(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    fn_name = ctx.unique_name("sim2real-cfmove-deny-")
    fn_etag = cf.create_function(
        Name=fn_name, FunctionCode=_DENY_ALL_JS.encode(),
        FunctionConfig={"Comment": "sim2real fixed 403", "Runtime": "cloudfront-js-2.0"},
    )["ETag"]
    ctx.on_cleanup(lambda: _drop_function(ctx, cf, fn_name))
    fn_arn = cf.publish_function(Name=fn_name, IfMatch=fn_etag)["FunctionSummary"]["FunctionMetadata"]["FunctionARN"]

    cert_arn = _issued_cert(ctx, acm, route53, zone_id, [moved])

    group = cf.create_connection_group(
        Name=ctx.unique_name("sim2real-cfmove-cg-"), Ipv6Enabled=False, Enabled=True,
        Tags={"Items": [_LABEL]},
    )["ConnectionGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(lambda: _drop_connection_group(ctx, cf, group_id))
    assert _GROUP_ID.match(group_id), f"CreateConnectionGroup returned an id of unexpected form: {group_id!r}"
    route_host = group["RoutingEndpoint"]
    assert _ROUTE_HOST.match(route_host), f"unexpected RoutingEndpoint form: {route_host!r}"

    dist_id = cf.create_distribution_with_tags(DistributionConfigWithTags={
        "DistributionConfig": {
            "CallerReference": ctx.unique_name("sim2real-cfmove-"),
            "Comment": "sim2real tenant domain takeover",
            "Enabled": True,
            "ConnectionMode": "tenant-only",
            "TenantConfig": {"ParameterDefinitions": []},
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "own-bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "own-bucket",
                "ViewerProtocolPolicy": "redirect-to-https",
                "CachePolicyId": _NO_CACHE_POLICY,
                "FunctionAssociations": {"Quantity": 1, "Items": [
                    {"FunctionARN": fn_arn, "EventType": "viewer-request"},
                ]},
            },
        },
        "Tags": {"Items": [_LABEL]},
    })["Distribution"]["Id"]
    ctx.on_cleanup(lambda: _drop_distribution(ctx, cf, dist_id))
    assert _DIST_ID.match(dist_id), f"CreateDistributionWithTags returned an id of unexpected form: {dist_id!r}"

    # The CNAME to the connection group is the DNS proof a takeover requires.
    _record(route53, zone_id, "UPSERT", moved, "CNAME", route_host)
    ctx.on_cleanup(_gone_on(lambda: _record(route53, zone_id, "DELETE", moved, "CNAME", route_host),
                            "InvalidChangeBatch"))

    source = cf.create_distribution_tenant(
        DistributionId=dist_id, Name=ctx.unique_name("sim2real-cfmove-source-"),
        Domains=[{"Domain": moved}], ConnectionGroupId=group_id,
        Customizations={"Certificate": {"Arn": cert_arn}}, Enabled=True, Tags={"Items": [_LABEL]},
    )["DistributionTenant"]
    source_id = source["Id"]
    ctx.on_cleanup(lambda: _drop_tenant(ctx, cf, source_id))
    assert _TENANT_ID.match(source_id), f"CreateDistributionTenant returned an id of unexpected form: {source_id!r}"

    _until(ctx, lambda: _domain_state(cf, source_id, moved), lambda s: s == "active", cap_s=1500,
           what="the first tenant's domain becoming active")
    before = cf.get_distribution_tenant_by_domain(Domain=moved)["DistributionTenant"]
    assert before["Id"] == source_id, f"before the move the domain should resolve to its tenant; got {before['Id']!r}"

    target_name = ctx.unique_name("sim2real-cfmove-target-")
    target = cf.create_distribution_tenant(
        DistributionId=dist_id, Name=target_name, Domains=[{"Domain": moved}],
        ConnectionGroupId=group_id, Customizations={"Certificate": {"Arn": cert_arn}},
        OnDomainTakeover="allow", Enabled=True, Tags={"Items": [_LABEL]},
    )["DistributionTenant"]
    target_id = target["Id"]
    ctx.on_cleanup(lambda: _drop_tenant(ctx, cf, target_id))
    assert _TENANT_ID.match(target_id), f"the taking tenant id has an unexpected form: {target_id!r}"
    assert target_id != source_id, "the takeover returned the previous holder instead of a new tenant"
    assert [d["Domain"] for d in target["Domains"]] == [moved], (
        f"the taking tenant should be created holding the moved domain; got {target['Domains']!r}"
    )

    after = _until(
        ctx, lambda: cf.get_distribution_tenant_by_domain(Domain=moved)["DistributionTenant"],
        lambda t: t["Id"] == target_id, cap_s=300, what="the domain lookup returning the taking tenant",
    )
    assert after["Name"] == target_name, f"the domain lookup returned tenant name {after['Name']!r}"
    left = _until(ctx, lambda: _domain_state(cf, source_id, moved), lambda s: s is None, cap_s=300,
                  what="the previous holder dropping the moved domain")
    assert left is None, f"the previous holder still lists the moved domain as {left!r}"
    taken = _domain_state(cf, target_id, moved)
    assert taken is not None, "the taking tenant does not list the moved domain on a fresh read"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
