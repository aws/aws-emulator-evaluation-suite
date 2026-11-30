"""multi-tenant-domain-name-parameter-limit-and-origin-path-update-limit-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-tenant-domain-name-parameter-limit-and-origin-path-update-limit-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: CloudFront's control plane is global and answers only in us-east-1.
CLOUDFRONT_REGION = "us-east-1"
#: The longest wait any step takes (a distribution reaching Deployed); a ceiling to fail at,
#: never a latency claim.
_DEPLOYED_DEADLINE_S = 900
#: The managed CachingOptimized cache policy.
CACHING_OPTIMIZED = "658327ea-f89d-4fab-a63d-7e88639e58f6"
_REFUSAL = (
    "InvalidArgument",
    "Your request exceeds the maximum number of parameters per field. Specify fewer "
    "parameters and try again.",
)


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A multi-tenant distribution origin DomainName with three TenantConfig parameters is
    refused with InvalidArgument and creates nothing, while two are accepted; widening an
    accepted two-parameter OriginPath to three on update is refused the same way, unchanged."""
    cf = ctx.client("cloudfront", region=CLOUDFRONT_REGION)
    tok = ctx.unique_name("sim2real-cfdn-pl-").lower()
    oac_id = _create_oac(ctx, cf, tok)

    three_domain = _domain_param_config(f"{tok}-dn3", oac_id, tok, "dn3", ["a", "b", "c"], ctx.region)
    three_domain["Comment"] = f"{tok} dn-three"
    code, message = _expect_error(
        lambda: cf.create_distribution(DistributionConfig=three_domain),
        "CreateDistribution with a three-parameter origin DomainName",
    )
    assert (code, message) == _REFUSAL, (
        f"the three-parameter DomainName refusal read {(code, message)!r}, expected {_REFUSAL!r}"
    )
    assert _ids_commented(cf, three_domain["Comment"]) == [], (
        "the refused three-parameter DomainName create left a distribution behind"
    )

    two_domain = _domain_param_config(f"{tok}-dn2", oac_id, tok, "dn2", ["a", "b"], ctx.region)
    two_domain["Comment"] = f"{tok} dn-two"
    domain_dist = _create_distribution(ctx, cf, two_domain)
    _wait_deployed(cf, domain_dist["Id"])
    domain_name = domain_dist["DistributionConfig"]["Origins"]["Items"][0]["DomainName"]
    expected_domain = _parameterized_domain(tok, "dn2", ["a", "b"], ctx.region)
    assert domain_name == expected_domain, (
        f"the two-parameter origin round-trips DomainName {domain_name!r}, expected "
        f"{expected_domain!r}"
    )
    assert _ids_commented(cf, two_domain["Comment"]) == [domain_dist["Id"]], (
        f"ListDistributions does not list exactly the accepted distribution {domain_dist['Id']!r}"
    )

    two_path = _path_param_config(f"{tok}-op", oac_id, "/{{a}}/{{b}}", ["a", "b"], ctx.region)
    two_path["Comment"] = f"{tok} op-two"
    path_dist = _create_distribution(ctx, cf, two_path)
    _wait_deployed(cf, path_dist["Id"])
    cfg_resp = cf.get_distribution_config(Id=path_dist["Id"])
    widened = cfg_resp["DistributionConfig"]
    widened["Origins"]["Items"][0]["OriginPath"] = "/{{a}}/{{b}}/{{c}}"
    widened["TenantConfig"]["ParameterDefinitions"] = _param_definitions(["a", "b", "c"])
    code2, message2 = _expect_error(
        lambda: cf.update_distribution(
            Id=path_dist["Id"], IfMatch=cfg_resp["ETag"], DistributionConfig=widened
        ),
        "UpdateDistribution widening an OriginPath to three parameters",
    )
    assert (code2, message2) == _REFUSAL, (
        f"the three-parameter OriginPath update refusal read {(code2, message2)!r}, expected "
        f"{_REFUSAL!r}"
    )
    after = cf.get_distribution_config(Id=path_dist["Id"])["DistributionConfig"]
    origin_path = after["Origins"]["Items"][0]["OriginPath"]
    assert origin_path == "/{{a}}/{{b}}", (
        f"GetDistributionConfig after the refused update reads OriginPath {origin_path!r}, "
        "expected the unchanged '/{{a}}/{{b}}'"
    )


def _expect_error(fn, description):
    """Call fn(); return the botocore error (code, message). An unexpected SUCCESS raises,
    because accepting a call AWS refuses must not read as a mere error-code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected {description} to raise, but it succeeded with {result!r}")


def _poll_until(probe, predicate, *, timeout_s, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result) holds; return it, or fail naming the last value."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s (last: {last!r})")


def _wait_deployed(cf, dist_id: str) -> str:
    """Poll GetDistribution to Status=Deployed and return the ETag read at that moment."""
    holder = {"etag": ""}

    def probe() -> str:
        resp = cf.get_distribution(Id=dist_id)
        holder["etag"] = resp["ETag"]
        return resp["Distribution"]["Status"]

    _poll_until(probe, lambda s: s == "Deployed", timeout_s=_DEPLOYED_DEADLINE_S, interval_s=10.0,
                description=f"distribution {dist_id} reaching Deployed")
    return holder["etag"]


def _retire_distribution(cf, dist_id: str) -> None:
    """Disable if enabled, wait for Deployed, delete; a failed delete raises."""
    try:
        resp = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    cfg, etag = resp["DistributionConfig"], resp["ETag"]
    if cfg.get("Enabled"):
        cfg["Enabled"] = False
        cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=cfg)
    etag = _wait_deployed(cf, dist_id)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)


def _create_oac(ctx, cf, name: str) -> str:
    """An S3 origin access control that signs every request with SigV4, with its cleanup."""
    oac_id = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name,
        "OriginAccessControlOriginType": "s3",
        "SigningBehavior": "always",
        "SigningProtocol": "sigv4",
    })["OriginAccessControl"]["Id"]

    def _delete() -> None:
        try:
            cf.delete_origin_access_control(
                Id=oac_id, IfMatch=cf.get_origin_access_control(Id=oac_id)["ETag"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchOriginAccessControl":
                raise

    ctx.on_cleanup(_delete)
    return oac_id


def _param_definitions(param_names: list[str]) -> list[dict]:
    """Required string TenantConfig.ParameterDefinitions entries for ``param_names``."""
    return [
        {
            "Name": name,
            "Definition": {"StringSchema": {"Comment": f"placeholder {name}", "Required": True}},
        }
        for name in param_names
    ]


def _placeholder(name: str) -> str:
    return "{{" + name + "}}"


def _parameterized_domain(tok: str, suffix_label: str, param_names: list[str], region: str) -> str:
    """An S3-style origin host whose first label is the hyphen-joined TenantConfig placeholders."""
    label = "-".join(_placeholder(n) for n in param_names)
    return f"{label}.{tok}-{suffix_label}.s3.{region}.amazonaws.com"


def _domain_param_config(
    caller_ref: str, oac_id: str, tok: str, suffix_label: str, param_names: list[str], region: str
) -> dict:
    """A tenant-only distribution config whose S3 origin DomainName references ``param_names``."""
    return _tenant_only_config(
        caller_ref, _parameterized_domain(tok, suffix_label, param_names, region), "", oac_id,
        param_names,
    )


def _path_param_config(
    caller_ref: str, oac_id: str, origin_path: str, param_names: list[str], region: str
) -> dict:
    """A tenant-only distribution config with a plain S3 origin whose OriginPath references
    ``param_names``."""
    return _tenant_only_config(
        caller_ref, f"{caller_ref}.s3.{region}.amazonaws.com", origin_path, oac_id, param_names
    )


def _tenant_only_config(
    caller_ref: str, origin_domain: str, origin_path: str, oac_id: str, param_names: list[str]
) -> dict:
    """A tenant-only distribution config with one S3 origin and a TenantConfig declaring
    ``param_names`` as required string parameters."""
    origin: dict = {
        "Id": "S3Origin",
        "DomainName": origin_domain,
        "OriginAccessControlId": oac_id,
        "S3OriginConfig": {"OriginAccessIdentity": ""},
    }
    if origin_path:
        origin["OriginPath"] = origin_path
    return {
        "CallerReference": caller_ref,
        "Comment": "sim2real multi-tenant parameter limit",
        "Enabled": False,
        "ConnectionMode": "tenant-only",
        "Origins": {"Quantity": 1, "Items": [origin]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "S3Origin",
            "ViewerProtocolPolicy": "redirect-to-https",
            "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                               "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
            "CachePolicyId": CACHING_OPTIMIZED,
            "Compress": True,
        },
        "HttpVersion": "http2",
        "ViewerCertificate": {"CloudFrontDefaultCertificate": True,
                              "MinimumProtocolVersion": "TLSv1.2_2021"},
        "TenantConfig": {"ParameterDefinitions": _param_definitions(param_names)},
    }


def _create_distribution(ctx, cf, config: dict) -> dict:
    """CreateDistribution with its retirement registered on the very next statement."""
    dist = cf.create_distribution(DistributionConfig=config)["Distribution"]
    ctx.on_cleanup(lambda dist_id=dist["Id"]: _retire_distribution(cf, dist_id))
    return dist


def _ids_commented(cf, comment: str) -> list[str]:
    """Ids ListDistributions returns whose Comment is exactly ``comment``."""
    found: list[str] = []
    kwargs: dict = {}
    while True:
        page = cf.list_distributions(**kwargs)["DistributionList"]
        found += [d["Id"] for d in page.get("Items") or [] if d.get("Comment") == comment]
        if not page.get("IsTruncated"):
            return found
        kwargs["Marker"] = page["NextMarker"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
