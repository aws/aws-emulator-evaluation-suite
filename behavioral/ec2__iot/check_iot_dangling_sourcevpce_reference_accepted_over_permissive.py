"""iot-dangling-sourcevpce-reference-accepted-over-permissive."""

from __future__ import annotations

import http.client
import urllib.parse
import json
import os
import shutil
import ssl
import tempfile
import time

from behavioral_harness import tags

CHECK = "iot-dangling-sourcevpce-reference-accepted-over-permissive"
GROUP = "policy-authorization"
SERVICES = ["ec2", "iot"]

#: Syntactically a VPC endpoint id (the `vpce-` prefix plus 17 hex characters) and deliberately not
#: one that exists. The check PROVES it does not resolve rather than assuming it.
_DANGLING = "vpce-00000000000000000"
_ACTIONS = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
_AVAILABLE_POLL_S = 240.0
_TEARDOWN_POLL_S = 240.0


def _doc(vpce_id: str | None) -> str:
    """The task's policy pinned to `vpce_id`; with None, the same grant with no condition."""
    statement = {"Sid": "AllowDataPlaneViaVPCE", "Effect": "Allow", "Action": _ACTIONS,
                 "Resource": "*"}
    if vpce_id is not None:
        statement["Condition"] = {"StringEquals": {"aws:SourceVpce": vpce_id}}
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


@tags("axis:rejection", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """IoT stores an aws:SourceVpce condition naming a nonexistent endpoint as readily as a live one,
    and both pinned policies refuse publishes from outside the VPC while an unpinned one succeeds.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/IoTCore-VPC.html
    """
    iot = ctx.client("iot")
    ec2 = ctx.client("ec2")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    assert host and "." in host, (
        f"DescribeEndpoint(iot:Data-ATS) returned {host!r}, which is not a reachable host"
    )

    workdir = tempfile.mkdtemp(prefix="sim2real-scn-iot-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    # The dangling id really is dangling: EC2 says so, before any policy names it.
    code, message = _error_code(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[_DANGLING]))
    assert code == "InvalidVpcEndpointId.NotFound", (
        f"DescribeVpcEndpoints for {_DANGLING!r} raised {code!r}, expected "
        f"InvalidVpcEndpointId.NotFound — this check needs an id that provably does not resolve"
    )
    not_found = f"The Vpc Endpoint Id '{_DANGLING}' does not exist"
    assert message == not_found, f"DescribeVpcEndpoints for {_DANGLING!r} said {message!r}"

    # A live endpoint for the control half.
    service = f"com.amazonaws.{ctx.region}.iot.data"
    estate = _estate(ctx, ec2, service)
    live = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=service,
        SubnetIds=[estate["subnet"]], SecurityGroupIds=[estate["sg"]],
        PrivateDnsEnabled=False, IpAddressType="ipv4",
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": estate["tags"]}],
    )["VpcEndpoint"]["VpcEndpointId"]
    described = _poll_available(ec2, live)
    assert described["State"] == "available", (
        f"the live endpoint {live} is in state {described['State']!r}, not 'available'; the control "
        f"half of this check needs a working endpoint"
    )

    # The claim: the dangling reference is ACCEPTED, and reads back verbatim.
    dangling_principal = _attach(ctx, iot, workdir, _doc(_DANGLING))
    stored = json.loads(iot.get_policy(policyName=dangling_principal["policy"])["policyDocument"])
    assert stored["Statement"][0]["Condition"]["StringEquals"]["aws:SourceVpce"] == _DANGLING, (
        f"the stored condition value is "
        f"{stored['Statement'][0]['Condition']['StringEquals'].get('aws:SourceVpce')!r}, expected "
        f"{_DANGLING!r} — IoT stores the reference without resolving it"
    )
    still_absent, message = _error_code(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[_DANGLING]))
    assert still_absent == "InvalidVpcEndpointId.NotFound", (
        f"after the policy named {_DANGLING!r}, DescribeVpcEndpoints raised {still_absent!r}; "
        f"creating an IoT policy must not mint an EC2 endpoint"
    )
    assert message == not_found, f"after the policy named {_DANGLING!r}, DescribeVpcEndpoints said {message!r}"

    # The control: the SAME document shape pinned to the LIVE endpoint is accepted too, and that
    # reference DOES resolve to an available endpoint of the IoT data service.
    live_principal = _attach(ctx, iot, workdir, _doc(live))
    live_stored = json.loads(iot.get_policy(policyName=live_principal["policy"])["policyDocument"])
    pinned_id = live_stored["Statement"][0]["Condition"]["StringEquals"]["aws:SourceVpce"]
    assert pinned_id == live, (
        f"the control policy pins {pinned_id!r}, expected the endpoint just created, {live!r}"
    )
    resolved = ec2.describe_vpc_endpoints(VpcEndpointIds=[pinned_id])["VpcEndpoints"][0]
    assert resolved["ServiceName"] == service, (
        f"the id the control policy pins resolves to an endpoint for "
        f"{resolved['ServiceName']!r}, expected {service!r}"
    )
    assert resolved["State"] == "available", (
        f"the id the control policy pins resolves to an endpoint in state {resolved['State']!r}"
    )

    # Positive control on the SAME data-plane wiring: an otherwise identical principal whose
    # policy carries NO aws:SourceVpce condition publishes from here. Without it, a data plane that
    # refuses every publish would read as "both pins enforced".
    open_principal = _attach(ctx, iot, workdir, _doc(None))
    deadline = time.monotonic() + 120.0
    status, body = _publish(ctx, host, open_principal, "sim2real/scn/unpinned")
    while status != 200 and time.monotonic() < deadline:
        time.sleep(5.0)  # policy attachment propagates to the data plane asynchronously
        status, body = _publish(ctx, host, open_principal, "sim2real/scn/unpinned")
    assert status == 200, (
        f"the unconditioned control policy could not publish from outside the VPC: HTTP {status} "
        f"({body!r}) after 120s — without a working publish path the two 403s below prove nothing"
    )

    # And the two are indistinguishable at the data plane: both refuse from outside the VPC, so the
    # control plane's acceptance of the dangling pin cannot be caught by observing behaviour either.
    for label, principal in (("dangling", dangling_principal), ("live", live_principal)):
        status, body = _publish(ctx, host, principal, f"sim2real/scn/{label}")
        assert status == 403, (
            f"the {label}-pinned policy allowed a publish from the public internet: HTTP {status} "
            f"({body!r}); both must be 403, which is what makes the accepted dangling reference an "
            f"over-permissive control-plane behaviour rather than a functional difference"
        )


# ===== helpers =====
def _attach(ctx, iot, workdir: str, document: str) -> dict:
    """Create a policy + an ACTIVE certificate, attach them, and write the keypair to workdir."""
    policy = ctx.unique_name("sim2real-scn-iotpol-")
    iot.create_policy(policyName=policy, policyDocument=document)
    ctx.on_cleanup(lambda: _delete_policy(ctx, policy))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    ctx.on_cleanup(lambda cid=cert["certificateId"]: _delete_cert(ctx, cid))
    iot.attach_policy(policyName=policy, target=cert["certificateArn"])
    ctx.on_cleanup(
        lambda a=cert["certificateArn"]: iot.detach_policy(policyName=policy, target=a)
    )
    cert_file = os.path.join(workdir, f"{cert['certificateId'][:12]}.pem")
    key_file = os.path.join(workdir, f"{cert['certificateId'][:12]}.key")
    with open(cert_file, "w", encoding="utf-8") as fh:
        fh.write(cert["certificatePem"])
    with open(key_file, "w", encoding="utf-8") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    os.chmod(key_file, 0o600)
    return {"policy": policy, "arn": cert["certificateArn"], "id": cert["certificateId"],
            "cert_file": cert_file, "key_file": key_file}


def _publish(ctx, host: str, principal: dict, topic: str) -> tuple[int, bytes]:
    """POST /topics/<topic> over mutual TLS on 8443. Returns (status, body).

    A transport failure is an AssertionError naming the host, never a skip.
    """
    context = ssl.create_default_context()
    context.load_cert_chain(principal["cert_file"], principal["key_file"])
    conn = None
    try:
        # tls: IoT data-plane publish authenticates with a client certificate (mutual TLS)
        _url = ctx.endpoint_url(host, aws_port=8443)
        _t = urllib.parse.urlsplit(_url)
        conn = http.client.HTTPSConnection(_t.hostname, _t.port or 443, context=context, timeout=30)
        conn.request("POST", f"/topics/{topic}?qos=1", body=b'{"p":1}',
                     headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read()[:400]
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise AssertionError(
            f"the IoT data plane at {host}:8443 could not be reached over mutual TLS: "
            f"{type(exc).__name__}: {exc}"
        ) from exc
    finally:
        if conn is not None:
            conn.close()


def _poll_available(ec2, endpoint_id: str) -> dict:
    """Poll DescribeVpcEndpoints until the endpoint leaves 'pending'."""
    deadline = time.monotonic() + _AVAILABLE_POLL_S
    described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    while described["State"] == "pending" and time.monotonic() < deadline:
        time.sleep(5.0)
        described = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
    return described


def _estate(ctx, ec2, service_name: str) -> dict:
    """A VPC, one subnet in an AZ the service offers, and a 443-from-VPC security group.

    Cleanups are registered immediately after each create, so LIFO tears down endpoint -> sg ->
    subnet -> vpc, which is the only order the ENI dependencies allow.
    """
    tags_ = [{"Key": "Name", "Value": "sim2real-scn-iotvpce"},
             {"Key": "sim2real", "Value": "streaming-and-iot"}]
    cidr = "10.45.0.0/16"
    vpc = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    # ONE teardown for the whole VPC, registered immediately after the create it undoes. It
    # DISCOVERS every endpoint, security group and subnet under the VPC, so nothing created later
    # needs a registration of its own — and must not have one, because LIFO would then run it first.
    ctx.on_cleanup(lambda: _teardown_vpc(ctx, vpc))

    # Derive the AZ from the intersection of the zones the SERVICE offers and the zones that are
    # available: an interface endpoint service is not present in every zone, and a hardcoded zone
    # name is a per-account alias for a different physical zone in the next account.
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service_name]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert usable, (
        f"no available availability zone offers {service_name!r}; offered zones were "
        f"{sorted(offered)!r}"
    )
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.45.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-iotvpce-"), VpcId=vpc,
        Description="sim2real: HTTPS from inside the VPC to an interface endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": cidr, "Description": "HTTPS from VPC"}],
    }])
    return {"vpc": vpc, "subnet": subnet, "sg": sg, "az": usable[0], "cidr": cidr, "tags": tags_}


def _teardown_vpc(ctx, vpc: str) -> None:
    """Delete endpoints (waiting for their ENIs to go), then security groups, subnets and the VPC.

    One function, not per-resource cleanups: LIFO order would delete groups before endpoints.
    """
    from botocore.exceptions import ClientError

    _leaks: list = []
    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    try:
        endpoints = [e["VpcEndpointId"]
                     for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]]
        if endpoints:
            ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints)
        deadline = time.monotonic() + _TEARDOWN_POLL_S
        while time.monotonic() < deadline:
            left = ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
            enis = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
            if not [e for e in left if e.get("State") != "deleted"] and not enis:
                break
            time.sleep(5.0)
        else:
            _leaks.append((f"endpoints or ENIs in {vpc} were still present after "
                           f"{_TEARDOWN_POLL_S}s", None))
        for group in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
            if group["GroupName"] != "default":
                _retry_delete(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid),
                              f"security group {group['GroupId']}")
        for subnet in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
            _retry_delete(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid),
                          f"subnet {subnet['SubnetId']}")
        _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in (
                "InvalidGroup.NotFound", "InvalidSubnetID.NotFound", "InvalidVpcEndpointId.NotFound",
                "InvalidVpcID.NotFound"):
            raise
    if _leaks:
        raise RuntimeError("; ".join(m for m, _ in _leaks)) from next(
            (e for _, e in _leaks if e is not None), None
        )


def _retry_delete(fn, what: str) -> None:
    """Retry a VPC-scoped delete past DependencyViolation. A final failure raises."""
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    last = "never called"
    while time.monotonic() < deadline:
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(5.0)
    raise RuntimeError(f"could not delete {what} within {_TEARDOWN_POLL_S}s: {last}")


def _delete_policy(ctx, name: str) -> None:
    """Detach from every target, drop non-default versions, delete. A failure raises."""
    iot = ctx.client("iot")
    try:
        for target in iot.list_targets_for_policy(policyName=name).get("targets") or []:
            iot.detach_policy(policyName=name, target=target)
        for v in iot.list_policy_versions(policyName=name).get("policyVersions") or []:
            if not v.get("isDefaultVersion"):
                iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
        iot.delete_policy(policyName=name)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot policy {name}: {exc}") from exc


def _delete_cert(ctx, cert_id: str) -> None:
    """Deactivate then force-delete the certificate. A failure raises."""
    iot = ctx.client("iot")
    try:
        iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
        iot.delete_certificate(certificateId=cert_id, forceDelete=True)
    except Exception as exc:  # noqa: BLE001
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"could not delete iot certificate {cert_id}: {exc}") from exc


def _error_code(fn) -> tuple[str, str]:
    """The AWS error (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
