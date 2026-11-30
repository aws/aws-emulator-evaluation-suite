"""ecprice-unknown-instance-state-filter-name-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecprice-unknown-instance-state-filter-name-rejected"
GROUP = "running-cost-estimate"
SERVICES = ["ec2", "pricing"]


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unrecognised filter NAME is refused, but an unrecognised state VALUE on the documented
    filter is a silent empty match: EC2 validates the filter vocabulary, never the state string,
    so a mistyped value prices to $0 with no error while a mistyped name is stopped outright.
    """
    ec2 = ctx.client("ec2")
    pricing = _pricing(ctx)
    token = ctx.unique_name("sim2real-ecprice-")
    ids = _launch(ctx, ec2, token, _ami(ec2, _LINUX_AMI), "t3.nano", _usable_az(ec2, "t3.nano"))
    running = _wait_running(ec2, token, 1)

    # Positive control: the documented filter name and value.
    assert [i["InstanceId"] for i in running] == ids, (
        f"instance-state-name=running returned {[i['InstanceId'] for i in running]!r}, expected {ids!r}"
    )
    attrs = _one_product(pricing, _price_filters("t3.nano", "Linux", ctx.region))["product"]["attributes"]
    assert attrs["instanceType"] == "t3.nano", f"the control lookup priced {attrs['instanceType']!r}"

    code, msg = _error(lambda: ec2.describe_instances(Filters=[
        {"Name": "tag:sim2real-probe", "Values": [token]},
        {"Name": "instance-state", "Values": ["running"]}]))
    expected_msg = "The filter 'instance-state' is invalid"
    assert (code, msg) == ("InvalidParameterValue", expected_msg), (
        f"an unknown filter name 'instance-state' was answered with ({code!r}, {msg!r}), expected "
        f"('InvalidParameterValue', {expected_msg!r})"
    )

    # Neighbouring case: the filter NAME is recognised but the VALUE is not a modelled instance
    # state. EC2 validates the filter vocabulary, not the state string, so this is a 200 with no
    # match rather than the InvalidParameterValue above — an estimate built on this filter would
    # silently price to zero instead of erroring.
    bogus = _instances(ec2, Filters=[
        {"Name": "tag:sim2real-probe", "Values": [token]},
        {"Name": "instance-state-name", "Values": ["sim2real-not-a-real-state"]}])
    assert bogus == [], (
        f"instance-state-name=sim2real-not-a-real-state must match nothing, not raise; got {bogus!r}"
    )


#: The Price List Query API is served from us-east-1 (and two other regions), never from most of the
#: regions a lease runs in, so the pricing client is pinned there whatever ctx.region is.
_PRICING_REGION = "us-east-1"

#: The `location` attribute the price filter keys on, per region code. Region display names are
#: stable global identifiers, unlike AZ names.
_LOCATION = {
    "us-east-1": "US East (N. Virginia)",
    "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)",
    "us-west-2": "US West (Oregon)",
    "eu-west-1": "EU (Ireland)",
    "eu-central-1": "EU (Frankfurt)",
}

#: The price filter set minus the three per-lookup fields (instanceType, operatingSystem and the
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
    """The price lookup's seven TERM_MATCH filters, keyed on `location` or on `regionCode`."""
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
    """The OS classification: Platform == 'windows' is Windows, anything else is Linux."""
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


def _usable_az(ec2, *types: str) -> str:
    """An available zone that offers every type in `types`: a zone EC2 picks itself can lack one,
    which fails RunInstances with Unsupported."""
    offered = None
    for t in types:
        zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [t]}])["InstanceTypeOfferings"]}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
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
    )
    ids = [i["InstanceId"] for i in resp["Instances"]]
    ctx.on_cleanup(lambda ids=ids: _terminate(ctx, ids))
    assert len(ids) == count, f"RunInstances(MinCount={count}) returned {ids!r}"
    return ids


def _terminate(ctx, ids: list[str]) -> None:
    try:
        ctx.client("ec2").terminate_instances(InstanceIds=ids)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise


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


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
