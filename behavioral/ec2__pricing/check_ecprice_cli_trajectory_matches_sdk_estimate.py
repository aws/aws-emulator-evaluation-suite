"""ecprice-cli-trajectory-matches-sdk-estimate."""

from __future__ import annotations

import json
import time
from collections import Counter

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "ecprice-cli-trajectory-matches-sdk-estimate"
GROUP = "running-cost-estimate"
SERVICES = ["ec2", "pricing"]


@tags("axis:happy-path", "cap:c5", "concern:representation", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The AWS CLI's text-output route to instance type, platform and on-demand pricing agrees
    with the boto3 SDK route, for the same running instances: an absent Platform renders as the
    literal text `None` and still classifies as Linux, and CLI `get-products` prices the same SKU.
    """
    require_tools("aws")
    ec2 = ctx.client("ec2")
    pricing = _pricing(ctx)
    token = ctx.unique_name("sim2real-ecprice-")
    az = _usable_az(ec2, "t3.nano", "t3.micro")
    _launch(ctx, ec2, token, _ami(ec2, _LINUX_AMI), "t3.nano", az)
    _launch(ctx, ec2, token, _ami(ec2, _WINDOWS_AMI), "t3.micro", az)
    running = _wait_running(ec2, token, 2)

    sdk = {}
    for (itype, os_name), n in Counter((i["InstanceType"], _os_of(i)) for i in running).items():
        sdk[(itype, os_name)] = (n, _on_demand_usd(
            _one_product(pricing, _price_filters(itype, os_name, ctx.region))))

    rows = _aws(ctx, "ec2", "describe-instances", "--region", ctx.region,
                "--filters", f"Name=tag:sim2real-probe,Values={token}",
                "Name=instance-state-name,Values=running",
                "--query", "Reservations[].Instances[].[InstanceType,Platform]", "--output", "text")
    lines = [ln.split("\t") for ln in rows.splitlines() if ln.strip()]
    assert len(lines) == 2, f"the CLI projection returned {lines!r}, expected two rows"
    cli_counts: Counter = Counter()
    for itype, platform in lines:
        cli_counts[(itype, "Windows" if platform.lower() == "windows" else "Linux")] += 1
    assert sorted(lines) == sorted([["t3.micro", "windows"], ["t3.nano", "None"]]), (
        f"the CLI text projection rows were {sorted(lines)!r}"
    )

    cli = {}
    for (itype, os_name), n in cli_counts.items():
        raw = _aws(ctx, "pricing", "get-products", "--region", _PRICING_REGION,
                   "--service-code", "AmazonEC2", "--filters",
                   *(f"Type=TERM_MATCH,Field={f['Field']},Value={f['Value']}"
                     for f in _price_filters(itype, os_name, ctx.region)),
                   "--max-results", "1", "--query", "PriceList[0]", "--output", "text")
        cli[(itype, os_name)] = (n, _on_demand_usd(json.loads(raw)))
    assert cli == sdk, f"the CLI route priced {cli!r}, the SDK route {sdk!r}"


def _aws(ctx, *argv: str) -> str:
    import subprocess

    proc = subprocess.run(["aws", *argv], env=ctx.subprocess_env(), capture_output=True,
                          text=True, timeout=120)
    assert proc.returncode == 0, f"aws {' '.join(argv[:2])} exited {proc.returncode}: {proc.stderr!r}"
    return proc.stdout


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
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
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


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
