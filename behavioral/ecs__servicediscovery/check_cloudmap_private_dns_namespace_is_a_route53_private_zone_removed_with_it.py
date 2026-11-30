"""cloudmap-private-dns-namespace-is-a-route53-private-zone-removed-with-it."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-private-dns-namespace-is-a-route53-private-zone-removed-with-it"
GROUP = "cloudmap-config"
SERVICES = ['servicediscovery', 'route53']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A private DNS namespace is a real Route 53 private hosted zone named after it, associated with
    exactly its VPC and linked to Cloud Map, and deleting the namespace deletes that zone: tasks in the
    VPC resolve service names only through it.
    """
    sd = ctx.client("servicediscovery")
    r53 = ctx.client("route53")
    tok = ctx.unique_name("sim2real-cm-")
    vpc = _vpc(ctx, tok)
    name = f"{tok}.local"
    ns_id = _namespace(ctx, vpc, name)

    namespace = sd.get_namespace(Id=ns_id)["Namespace"]
    assert (namespace["Name"], namespace["Type"]) == (name, "DNS_PRIVATE"), (
        f"the namespace reads {(namespace['Name'], namespace['Type'])!r}, expected {(name, 'DNS_PRIVATE')!r}"
    )
    zone_id = namespace["Properties"]["DnsProperties"]["HostedZoneId"]
    zone = r53.get_hosted_zone(Id=zone_id)
    hz = zone["HostedZone"]
    assert hz["Name"] == f"{name}.", f"the namespace's hosted zone is named {hz['Name']!r}, expected {name + '.'!r}"
    assert hz["Config"]["PrivateZone"] is True, f"a private DNS namespace's zone must be private, got {hz['Config']!r}"
    assert zone["VPCs"] == [{"VPCRegion": ctx.region, "VPCId": vpc}], (
        f"the zone must be associated with exactly the namespace's VPC {vpc} in {ctx.region}, got {zone['VPCs']!r}"
    )
    linked = hz.get("LinkedService", {}).get("ServicePrincipal")
    assert linked == "servicediscovery.amazonaws.com", (
        f"the zone must be linked to Cloud Map as its managing service, LinkedService is {hz.get('LinkedService')!r}"
    )

    op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    _operation(sd, op_id, "DELETE_NAMESPACE")
    _poll(lambda: _zone_resolves(r53, zone_id), lambda present: not present, timeout_s=180.0,
          what=f"hosted zone {zone_id} gone after its namespace was deleted")
    got = _error(lambda: r53.get_hosted_zone(Id=zone_id))
    expected = ("NoSuchHostedZone", f"No hosted zone found with ID: {zone_id}")
    assert got == expected, f"GetHostedZone on the deleted namespace's zone must be {expected!r}, got {got!r}"

    mutate_got = _error(lambda: r53.delete_hosted_zone(Id=zone_id))
    assert mutate_got == expected, (
        f"DeleteHostedZone on the already-gone zone must be {expected!r}, got {mutate_got!r}"
    )


def _zone_resolves(r53, zone_id: str) -> bool:
    """Whether GetHostedZone still resolves the zone; only NoSuchHostedZone means it does not."""
    try:
        r53.get_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchHostedZone":
            return False
        raise
    return True


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; raises if the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it")


def _poll(probe, predicate, *, timeout_s=300.0, interval_s=3.0, what="condition"):
    """Poll probe() until predicate(result) holds; raise naming the last result on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _operation(sd, op_id: str, kind: str) -> dict:
    """The Cloud Map operation polled to a terminal status; anything but SUCCESS raises."""
    op = _poll(lambda: sd.get_operation(OperationId=op_id)["Operation"],
               lambda o: o["Status"] in ("SUCCESS", "FAIL"), what=f"{kind} operation {op_id} terminal")
    assert (op["Status"], op["Type"]) == ("SUCCESS", kind), (
        f"{kind} operation ended {op['Status']!r} type {op.get('Type')!r}: {op.get('ErrorMessage')!r}"
    )
    return op


def _teardown(undo, *, gone=(), busy=(), budget_s=600.0):
    """A cleanup running undo(): not-found means gone, a draining dependency is retried, the rest raise."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in gone:
                    return
                if code in busy and time.monotonic() < deadline:
                    time.sleep(10)
                    continue
                raise

    return run_undo


def _vpc(ctx, tok: str) -> str:
    """A VPC of the check's own, with the DNS attributes a private hosted zone needs."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tok}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), gone=("InvalidVpcID.NotFound",),
                             busy=("DependencyViolation",)))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, what=f"vpc {vpc} available")
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    return vpc


def _namespace(ctx, vpc: str, name: str) -> str:
    """A private DNS namespace in the VPC, created through its async operation; its delete raises on FAIL."""
    sd = ctx.client("servicediscovery")
    op_id = sd.create_private_dns_namespace(Name=name, Vpc=vpc,
                                            Tags=[{"Key": "sim2real", "Value": CHECK}])["OperationId"]
    ns_id = _operation(sd, op_id, "CREATE_NAMESPACE")["Targets"]["NAMESPACE"]

    def drop() -> None:
        try:
            del_op = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            raise
        _operation(sd, del_op, "DELETE_NAMESPACE")

    ctx.on_cleanup(drop)
    return ns_id


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
