"""cloudmap-deregister-instance-removes-only-its-route53-record."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-deregister-instance-removes-only-its-route53-record"
GROUP = "cloudmap-discovery"
SERVICES = ['servicediscovery', 'route53']


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each instance of a multivalue DNS service is its own A record set in the namespace's Route 53 zone,
    keyed by instance id, and DeregisterInstance deletes exactly that record set while the sibling's stays:
    DNS clients stop resolving the deregistered address, not the whole service.
    """
    sd = ctx.client("servicediscovery")
    tok = ctx.unique_name("sim2real-cm-")
    vpc = _vpc(ctx, tok)
    ns_name = f"{tok}.local"
    ns_id = _namespace(ctx, vpc, ns_name)
    svc_name = ctx.unique_name("sim2real-svc-")
    svc = _service(ctx, ns_id, svc_name, ttl=60)
    doomed, control = "sim2real-doomed", "sim2real-control"
    _register(ctx, svc, doomed, "10.0.0.11")
    _register(ctx, svc, control, "10.0.0.12")

    fqdn = f"{svc_name}.{ns_name}."
    both = {doomed: (60, True, ["10.0.0.11"]), control: (60, True, ["10.0.0.12"])}
    got = _poll(lambda: _a_records(ctx, ns_id, fqdn), lambda r: len(r) == 2, timeout_s=180.0,
                what=f"two A record sets at {fqdn}")
    assert got == both, f"each instance must be its own multivalue A record set, expected {both!r}, got {got!r}"

    op_id = sd.deregister_instance(ServiceId=svc, InstanceId=doomed)["OperationId"]
    _operation(sd, op_id, "DEREGISTER_INSTANCE")
    left = _poll(lambda: _a_records(ctx, ns_id, fqdn), lambda r: doomed not in r, timeout_s=180.0,
                 what=f"the {doomed} record set gone from {fqdn}")
    assert left == {control: (60, True, ["10.0.0.12"])}, (
        f"only the deregistered instance's record set may go; the zone holds {left!r}"
    )
    listed = sorted(i["Id"] for i in sd.list_instances(ServiceId=svc)["Instances"])
    assert listed == [control], f"ListInstances must agree only {control} remains, got {listed!r}"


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


def _service(ctx, ns_id: str, name: str, ttl: int) -> str:
    """A Cloud Map service publishing one multivalue A record per instance; its delete raises on failure."""
    sd = ctx.client("servicediscovery")
    svc = sd.create_service(Name=name, NamespaceId=ns_id,
                            DnsConfig={"RoutingPolicy": "MULTIVALUE", "DnsRecords": [{"Type": "A", "TTL": ttl}]},
                            Tags=[{"Key": "sim2real", "Value": CHECK}])["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=svc), gone=("ServiceNotFound",),
                             busy=("ResourceInUse",)))
    return svc


def _register(ctx, svc: str, instance: str, ip: str) -> None:
    """RegisterInstance through its operation; deregistration registered at once."""
    sd = ctx.client("servicediscovery")
    op_id = sd.register_instance(ServiceId=svc, InstanceId=instance,
                                 Attributes={"AWS_INSTANCE_IPV4": ip})["OperationId"]

    def drop() -> None:
        try:
            del_op = sd.deregister_instance(ServiceId=svc, InstanceId=instance)["OperationId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("InstanceNotFound", "ServiceNotFound"):
                return
            raise
        _operation(sd, del_op, "DEREGISTER_INSTANCE")

    ctx.on_cleanup(drop)
    _operation(sd, op_id, "REGISTER_INSTANCE")


def _a_records(ctx, ns_id: str, fqdn: str) -> dict:
    """{SetIdentifier: (TTL, MultiValueAnswer, [values])} for every A record set at fqdn in the namespace zone."""
    zone = ctx.client("servicediscovery").get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"][
        "HostedZoneId"]
    sets = ctx.client("route53").list_resource_record_sets(
        HostedZoneId=zone, StartRecordName=fqdn, StartRecordType="A", MaxItems="100")["ResourceRecordSets"]
    return {s.get("SetIdentifier"): (s.get("TTL"), s.get("MultiValueAnswer"),
                                     sorted(r["Value"] for r in s["ResourceRecords"]))
            for s in sets if s["Name"] == fqdn and s["Type"] == "A"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
