"""ecprice-running-filter-excludes-stopped-instance-from-estimate."""

from __future__ import annotations

import json
import sys
import time
from collections import Counter

from behavioral_harness import tags

CHECK = "ecprice-running-filter-excludes-stopped-instance-from-estimate"
GROUP = "running-cost-estimate"
SERVICES = ["ec2", "pricing"]


@tags("axis:happy-path", "cap:c4", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stopped instance drops out of the instance-state-name=running set, and so out of the priced
    estimate, while the tag filter alone still returns it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html
    """
    ec2 = ctx.client("ec2")
    pricing = _pricing(ctx)
    token = ctx.unique_name("sim2real-ecprice-")
    az = _usable_az(ctx, ec2, "t3.nano")
    ids = _launch(ctx, ec2, token, _ami(ec2, _LINUX_AMI), "t3.nano", az, count=2)
    _wait_running(ec2, token, 2)

    stopped = sorted(ids)[0]
    ec2.stop_instances(InstanceIds=[stopped])
    _poll(lambda: _instances(ec2, InstanceIds=[stopped])[0]["State"]["Name"],
          lambda s: s == "stopped", timeout_s=float(_RUNNING_DEADLINE_S), interval_s=5.0,
          description=f"{stopped} stopped")

    # Positive control: without the state filter both instances are still describable.
    every = sorted(i["InstanceId"] for i in _instances(ec2, Filters=_tagged(token)))
    assert every == sorted(ids), f"the tag filter alone returns {every!r}, expected {sorted(ids)!r}"

    running = _instances(ec2, Filters=_tagged(token, "running"))
    running_ids = sorted(i["InstanceId"] for i in running)
    want = sorted(set(ids) - {stopped})
    assert running_ids == want, (
        f"the running filter returned {running_ids!r} after {stopped!r} stopped, expected {want!r}"
    )

    combos = Counter((i["InstanceType"], _os_of(i)) for i in running)
    assert combos == Counter({("t3.nano", "Linux"): 1}), (
        f"the running set groups to {dict(combos)!r}, expected one t3.nano Linux"
    )
    product = _one_product(pricing, _price_filters("t3.nano", "Linux", ctx.region), 1)
    rate = _on_demand_usd(product)
    assert rate > 0, f"the t3.nano Linux on-demand rate is {rate!r}"


#: The Price List Query API is served from us-east-1 (and two other regions), not from most
#: regions, so the pricing client is pinned there whatever ctx.region is.
_PRICING_REGION = "us-east-1"

#: The pricing `location` attribute, per region code. Region display names are
#: stable global identifiers, unlike AZ names.
_LOCATION = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "eu-west-1": "EU (Ireland)",
    "eu-central-1": "EU (Frankfurt)",
}

#: The filter set minus the three per-lookup fields (instanceType, operatingSystem and the
#: region field): shared tenancy, no pre-installed software, used capacity, no license.
_FIXED_FILTERS = (
    ("tenancy", "Shared"),
    ("preInstalledSw", "NA"),
    ("capacitystatus", "Used"),
    ("licenseModel", "No License required"),
)

#: AMI name patterns, resolved at run time to the newest Amazon-owned image. Never an AMI id: ids are
#: per region and per publication.
_LINUX_AMI = "al2023-ami-minimal-*-x86_64"
_WINDOWS_AMI = "Windows_Server-2022-English-Full-Base-*"

#: Instance launch-to-running budget; Windows reaches `running` as fast as Linux, the OS boot is
#: not part of the state.
_RUNNING_DEADLINE_S = 240


def _pricing(ctx):
    return ctx.client("pricing", region=_PRICING_REGION)


def _filters(**fields) -> list[dict]:
    return [{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in fields.items()]


def _price_filters(itype: str, os_name: str, region: str, *, by: str = "location") -> list[dict]:
    """The seven TERM_MATCH filters of the price lookup, keyed on `location` or on `regionCode`."""
    assert region in _LOCATION, f"no pricing location name recorded for region {region!r}"
    region_field = {"location": _LOCATION[region]} if by == "location" else {"regionCode": region}
    return _filters(instanceType=itype, operatingSystem=os_name, **region_field,
                    **dict(_FIXED_FILTERS))


def _products(pricing, filters: list[dict], max_results: int = 100) -> list[dict]:
    """Every product matching `filters`, paginated, each PriceList entry parsed."""
    out: list[dict] = []
    kw = {"ServiceCode": "AmazonEC2", "Filters": filters, "MaxResults": max_results}
    while True:
        resp = pricing.get_products(**kw)
        out.extend(json.loads(p) for p in resp["PriceList"])
        if not resp.get("NextToken"):
            return out
        kw["NextToken"] = resp["NextToken"]


def _one_product(pricing, filters: list[dict], max_results: int = 100) -> dict:
    """The single product `filters` identify, asserting it is exactly one."""
    got = _products(pricing, filters, max_results)
    skus = [p["product"]["sku"] for p in got]
    assert len(got) == 1, f"the filter set {filters!r} matched {len(got)} SKUs: {skus!r}"
    return got[0]


def _on_demand_usd(product: dict) -> float:
    """The single OnDemand hourly USD rate of one product, asserting the shape it is read from."""
    terms = list(product["terms"]["OnDemand"].values())
    assert len(terms) == 1, f"expected one OnDemand term, got {len(terms)}: {terms!r}"
    dims = list(terms[0]["priceDimensions"].values())
    assert len(dims) == 1, f"expected one price dimension, got {len(dims)}: {dims!r}"
    assert dims[0]["unit"] == "Hrs", f"the on-demand dimension is priced per {dims[0]['unit']!r}"
    return float(dims[0]["pricePerUnit"]["USD"])


def _os_of(inst: dict) -> str:
    """Platform == 'windows' is Windows, anything else is Linux."""
    return "Windows" if (inst.get("Platform") or "").lower() == "windows" else "Linux"


def _instances(ec2, **kw) -> list[dict]:
    """Every instance matching kw, flattened out of Reservations, paginated."""
    out: list[dict] = []
    for page in ec2.get_paginator("describe_instances").paginate(**kw):
        out.extend(i for r in page["Reservations"] for i in r["Instances"])
    return out


def _tagged(token: str, *states: str) -> list[dict]:
    f = [{"Name": "tag:sim2real-probe", "Values": [token]}]
    if states:
        f.append({"Name": "instance-state-name", "Values": list(states)})
    return f


def _ami(ec2, pattern: str) -> str:
    imgs = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": [pattern]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert imgs, f"no available Amazon-owned AMI matches {pattern!r} in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_az(ctx, ec2, *types: str) -> str:
    """An available zone of the shared network that offers every type in `types`.

    A zone EC2 picks itself can lack one, which fails RunInstances with Unsupported.
    """
    offered = None
    for t in types:
        zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [t]},
                     {"Name": "location", "Values": ctx.network().availability_zones}])["InstanceTypeOfferings"]}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-name", "Values": ctx.network().availability_zones}])["AvailabilityZones"]
        if z["ZoneName"] in (offered or set()))
    assert usable, f"no available AZ offers {types!r}; offerings were {sorted(offered or [])!r}"
    return usable[0]


def _launch(ctx, ec2, token: str, image: str, itype: str, az: str, count: int = 1) -> list[str]:
    """One RunInstances call (one reservation) of `count` instances, terminated on cleanup.

    The cleanup is registered before the response is read, so an assertion below cannot strand them.
    """
    resp = ec2.run_instances(
        ImageId=image, InstanceType=itype, MinCount=count, MaxCount=count,
        Placement={"AvailabilityZone": az},
        TagSpecifications=[{"ResourceType": "instance", "Tags": [
            {"Key": "Name", "Value": token}, {"Key": "sim2real-probe", "Value": token}]}],
            SubnetId=_network_subnet_in(ctx, az),
    )
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda ids=ids: _terminate(ctx, ids))
    assert len(ids) == count, f"RunInstances(MinCount={count}) returned {ids!r}"
    return ids


def _terminate(ctx, ids: list[str]) -> None:
    try:
        ctx.client("ec2").terminate_instances(InstanceIds=ids)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("InvalidInstanceID.NotFound",):
            raise RuntimeError(f"could not terminate {ids!r}: {exc}") from exc


def _wait_running(ec2, token: str, n: int) -> list[dict]:
    """Poll the TAG filter (not InstanceIds: a fresh id is not yet describable and raises
    InvalidInstanceID.NotFound) until exactly n tagged instances are running."""
    return _poll(lambda: _instances(ec2, Filters=_tagged(token, "pending", "running")),
                 lambda got: len(got) == n and all(i["State"]["Name"] == "running" for i in got),
                 timeout_s=float(_RUNNING_DEADLINE_S), interval_s=4.0,
                 description=f"{n} instances tagged {token} running")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _network_subnet_in(ctx, zone) -> str:
    """The shared network's subnet in `zone`."""
    by_zone = ctx.network().subnets
    if zone not in by_zone:
        raise AssertionError(f"the run's shared network has no subnet in {zone}")
    return by_zone[zone]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
