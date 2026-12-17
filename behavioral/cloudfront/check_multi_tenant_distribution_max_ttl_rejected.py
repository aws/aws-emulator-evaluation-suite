"""multi-tenant-distribution-max-ttl-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multi-tenant-distribution-max-ttl-rejected"
GROUP = "multi-tenant-distribution"
SERVICES = ["cloudfront"]

#: The AWS managed CachingDisabled cache policy, a public id every account can attach.
_CACHING_DISABLED = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
#: Upper bound on a distribution settling to Deployed before it can be deleted.
_SETTLE_S = 1200


def _config(ref: str, mode: str, max_ttl: int | None) -> dict:
    behavior = {
        "TargetOriginId": "site",
        "ViewerProtocolPolicy": "https-only",
        "AllowedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"],
                           "CachedMethods": {"Quantity": 2, "Items": ["GET", "HEAD"]}},
        "CachePolicyId": _CACHING_DISABLED,
    }
    if max_ttl is not None:
        behavior["MaxTTL"] = max_ttl
    cfg = {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "site",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443,
                                   "OriginProtocolPolicy": "https-only"},
        }]},
        "DefaultCacheBehavior": behavior,
    }
    if mode == "tenant-only":
        cfg["ConnectionMode"] = "tenant-only"
    return cfg


def _retire(cf, dist_id: str) -> None:
    """Wait for the disabled distribution to settle, then delete it with its current ETag."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        try:
            got = cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return
            raise
        if got["Distribution"]["Status"] == "Deployed":
            cf.delete_distribution(Id=dist_id, IfMatch=got["ETag"])
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"distribution still {got['Distribution']['Status']!r} after {_SETTLE_S}s")
        # poll-interval: a disabled distribution takes minutes to settle; 10 s keeps the reads few.
        time.sleep(10)


def _refused_create(ctx, cf, config: dict) -> tuple[str, str]:
    """The (code, message) a create of ``config`` is refused with; a distribution created by a
    wrong success is registered for retirement before the failure is raised."""
    try:
        result = cf.create_distribution(DistributionConfig=config)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    ctx.on_cleanup(lambda i=result["Distribution"]["Id"]: _retire(cf, i))
    raise AssertionError(
        f"the create of {config['Comment']!r} was expected to be refused, but it was created"
    )


def _comments_in(cf, mode: str, comment: str) -> list[str]:
    """Ids of distributions in one connection-mode listing that carry ``comment``."""
    ids: list[str] = []
    kwargs = {"ConnectionMode": mode}
    while True:
        page = cf.list_distributions_by_connection_mode(**kwargs)["DistributionList"]
        ids += [d["Id"] for d in page.get("Items") or [] if d.get("Comment") == comment]
        if not page.get("IsTruncated"):
            return ids
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tenant-only distribution refuses MaxTTL on its cache behavior with its own InvalidArgument,
    ahead of the cache-policy rule a direct distribution reports; without MaxTTL it is created.
    """
    cf = ctx.client("cloudfront")
    tok = ctx.unique_name("sim2real-cfmt-ttl-")

    tenant_bad = _config(f"{tok}-t", "tenant-only", 3600)
    code, message = _refused_create(ctx, cf, tenant_bad)
    got = (code, message)
    want = ("InvalidArgument", "You can't specify the MaxTTL field for a multi-tenant distribution.")
    assert got == want, f"tenant-only with MaxTTL was refused with {got!r}, expected {want!r}"

    direct_bad = _config(f"{tok}-d", "direct", 3600)
    code, message = _refused_create(ctx, cf, direct_bad)
    got = (code, message)
    want = ("InvalidArgument",
            "The parameter MaxTTL cannot be used when a cache policy is associated to the cache behavior.")
    assert got == want, f"direct with MaxTTL was refused with {got!r}, expected {want!r}"

    control_cfg = _config(f"{tok}-c", "tenant-only", None)
    control = cf.create_distribution(DistributionConfig=control_cfg)["Distribution"]
    ctx.on_cleanup(lambda i=control["Id"]: _retire(cf, i))
    assert isinstance(control["Id"], str) and re.fullmatch(r"E[A-Z0-9]{8,20}", control["Id"]), (
        f"the control was created with an id of {len(str(control['Id']))} characters, not an "
        "E-prefixed uppercase alphanumeric distribution id"
    )
    behavior = control["DistributionConfig"]["DefaultCacheBehavior"]
    assert control["DistributionConfig"].get("ConnectionMode") == "tenant-only", (
        f"the control reports ConnectionMode {control['DistributionConfig'].get('ConnectionMode')!r}"
    )
    assert behavior.get("CachePolicyId") == _CACHING_DISABLED, (
        f"the control's cache behavior carries CachePolicyId {behavior.get('CachePolicyId')!r}"
    )

    for refused in (tenant_bad["Comment"], direct_bad["Comment"]):
        for mode in ("tenant-only", "direct"):
            left = _comments_in(cf, mode, refused)
            assert left == [], f"a refused create left {len(left)} {mode} distribution(s) behind"
    deadline = time.monotonic() + 120
    listed = _comments_in(cf, "tenant-only", control_cfg["Comment"])
    while listed != [control["Id"]] and time.monotonic() < deadline:
        time.sleep(2)
        listed = _comments_in(cf, "tenant-only", control_cfg["Comment"])
    assert listed == [control["Id"]], (
        f"the control is listed {len(listed)} time(s) among tenant-only distributions, expected once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
