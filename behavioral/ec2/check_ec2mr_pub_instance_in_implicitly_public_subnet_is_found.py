"""ec2mr-pub-instance-in-implicitly-public-subnet-is-found."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-pub-instance-in-implicitly-public-subnet-is-found"
GROUP = "public-subnet-derivation-instances"
SERVICES = ["ec2"]

#: The whole task's answer for one region, end to end, including a terminate and its state
#: transition. Declared here because `behavioral_validate._declared_deadline_s` reads the poll
#: deadline out of this source: a value above 300 lifts the suite's re-validation ceiling to 1800 s,
#: which is the only supported mechanism — an env-var gate is deleted and lints as `env-gated-skip`.
_INSTANCE_DEADLINE_S = 600


@tags("axis:happy-path", "cap:c1", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An instance in a subnet with no explicit route-table association of its own is found by the
    derived answer only through the VPC's main-table fallback, is absent once the derivation is
    restricted to explicit associations, and drops out of the answer once terminated.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    # ctx.network()'s subnets carry no explicit route-table association, so they resolve to public
    # only through the VPC's main table -- the fallback branch this check exercises.
    net = ctx.network()
    vpc = net.vpc_id
    az = _usable_az(ec2, azs=net.availability_zones)
    subnet = net.subnets[az]

    assert _tables_for_subnet(ec2, subnet) == [], (
        f"subnet {subnet!r} has an EXPLICIT route-table association "
        f"({_tables_for_subnet(ec2, subnet)!r}); this check needs the implicit shape that "
        f"ctx.network() creates with no explicit association of its own"
    )
    main_tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]},
                 {"Name": "association.main", "Values": ["true"]}])["RouteTables"]
    assert len(main_tables) == 1 and _is_public(main_tables[0]), (
        f"this VPC's main route table must carry 0.0.0.0/0 -> igw-* for this branch to be "
        f"exercised; it reports {[t.get('Routes') for t in main_tables]!r}"
    )

    ami = _al2023_ami(ctx)
    inst = ec2.run_instances(
        ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=_tags("instance", name))["Instances"][0]["InstanceId"]
    # Registered IMMEDIATELY after the create it undoes, before any assertion.
    ctx.on_cleanup(lambda: _drop_instance(ctx, inst))
    state = _poll_until(lambda: _state(ec2, inst), lambda s: s == "running",
                        timeout_s=float(_INSTANCE_DEADLINE_S), interval_s=5.0,
                        description=f"instance {inst} running")
    assert state == "running", f"instance {inst!r} reached {state!r}, expected 'running'"

    # --- the derived answer: public-subnet membership from route tables, subnets and instances -- #
    answer = _public_instances(ec2)
    assert inst in answer, (
        f"instance {inst!r} in the implicitly-public subnet {subnet!r} is missing from the derived "
        f"answer {sorted(answer)!r} — only the main-table fallback finds it, so this is the branch "
        f"that did not fire"
    )

    # --- and the explicit-only derivation MISSES it, which is the whole point ----------------- #
    explicit_only = _public_instances(ec2, main_fallback=False)
    assert inst not in explicit_only, (
        f"a derivation restricted to EXPLICIT route-table associations still found {inst!r}: "
        f"{sorted(explicit_only)!r}. The subnet has no explicit association, so an implementation "
        f"that answers this confidently is inventing one"
    )

    # --- the state filter: a terminated instance leaves the answer ---------------------------- #
    ec2.terminate_instances(InstanceIds=[inst])
    gone = _poll_until(lambda: _state(ec2, inst), lambda s: s in ("shutting-down", "terminated"),
                       timeout_s=float(_INSTANCE_DEADLINE_S), interval_s=5.0,
                       description=f"instance {inst} leaving the running states")
    assert gone in ("shutting-down", "terminated"), (
        f"instance {inst!r} is {gone!r} after terminate_instances"
    )
    after = _poll_until(lambda: _public_instances(ec2), lambda a: inst not in a,
                        timeout_s=float(_INSTANCE_DEADLINE_S), interval_s=5.0,
                        description=f"instance {inst} out of the public-subnet answer")
    assert inst not in after, (
        f"terminated instance {inst!r} is still in the derived answer {sorted(after)!r} — the "
        f"instance-state filter admits only pending/running/stopping/stopped"
    )


# ===== helpers =====
def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _al2023_ami(ctx) -> str:
    """The region's current Amazon Linux 2023 x86_64 AMI, from the public SSM alias.

    Not a hardcoded ami-* id: AMI ids are per-region and rotate, so a literal breaks the check in two
    of the three scenario regions and again whenever the image is republished.
    """
    p = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64")
    ami = p["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the SSM AMI alias resolved to {ami!r}, expected an ami-* id"
    return ami


def _usable_az(ec2, instance_type: str = "t3.micro", *, azs: list[str] | None = None) -> str:
    """An availability zone offering instance_type, restricted to azs when given.

    Derived from both catalogues. Measured: an AZ AWS picks need not offer t3.micro.
    """
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    candidates = offered if azs is None else offered & set(azs)
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in candidates)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r} among "
        f"{sorted(candidates)!r}"
    )
    return usable[0]


def _state(ec2, inst: str) -> str:
    """The instance's state, or "not-yet-visible" while the id is still propagating.

    RunInstances returns an id that DescribeInstances does not resolve yet: measured against real AWS,
    `InvalidInstanceID.NotFound` one call after a successful launch. Letting that propagate would abort
    the poll below with an ERROR that reads exactly like a fidelity gap, so it is folded into a state
    the predicate simply has not reached. A genuinely absent instance therefore never satisfies the
    poll and the check still fails loudly, on the deadline, naming this value.
    """
    from botocore.exceptions import ClientError

    try:
        r = ec2.describe_instances(InstanceIds=[inst])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    assert r and r[0]["Instances"], f"describe_instances({inst!r}) returned no instance"
    return r[0]["Instances"][0]["State"]["Name"]


def _tables_for_subnet(ec2, subnet: str) -> list[str]:
    return sorted(t["RouteTableId"] for t in ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet]}])["RouteTables"])


def _is_public(table: dict) -> bool:
    return any(r.get("DestinationCidrBlock") == "0.0.0.0/0"
               and str(r.get("GatewayId", "")).startswith("igw-")
               for r in table.get("Routes") or [])


def _public_instances(ec2, *, main_fallback: bool = True) -> set[str]:
    """The derived public-subnet-instance answer for one region, paginated.

    `main_fallback=False` is the ABLATION: the same derivation with only the explicit-association
    branch, which is what an emulator implementing `association.subnet-id` and nothing else can
    produce. Keeping both in one function is what makes the two answers comparable.
    """
    assert ec2.can_paginate("describe_route_tables"), "describe_route_tables reports no paginator"
    assert ec2.can_paginate("describe_instances"), "describe_instances reports no paginator"
    explicit: set[str] = set()
    public: set[str] = set()
    main_public: dict[str, bool] = {}
    for page in ec2.get_paginator("describe_route_tables").paginate():
        for t in page["RouteTables"]:
            pub = _is_public(t)
            for a in t.get("Associations") or []:
                if a.get("Main"):
                    main_public[t["VpcId"]] = pub
                elif a.get("SubnetId"):
                    explicit.add(a["SubnetId"])
                    if pub:
                        public.add(a["SubnetId"])
    if main_fallback:
        # Only a VPC whose main table is public holds an implicitly public subnet.
        mains = sorted(v for v, pub in main_public.items() if pub)
        pages = ec2.get_paginator("describe_subnets").paginate(
            Filters=[{"Name": "vpc-id", "Values": mains}]) if mains else []
        for page in pages:
            for s in page["Subnets"]:
                if s["SubnetId"] not in explicit and main_public.get(s["VpcId"]):
                    public.add(s["SubnetId"])
    found: set[str] = set()
    for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "instance-state-name",
                      "Values": ["pending", "running", "stopping", "stopped"]}]):
        for res in page["Reservations"]:
            for i in res["Instances"]:
                if i.get("SubnetId") in public:
                    found.add(i["InstanceId"])
    return found


def _drop_instance(ctx, inst: str) -> None:
    """Terminate and wait: a live ENI in a subnet blocks every later subnet delete in the account."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[inst])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _poll_until(lambda: _state(ec2, inst), lambda s: s == "terminated",
                timeout_s=600.0, interval_s=10.0, description=f"instance {inst} terminated")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
