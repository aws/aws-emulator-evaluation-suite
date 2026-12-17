"""broker-endpoint-fqdn-is-named-by-its-tls-certificate-san."""
from __future__ import annotations

import json
import re
import secrets
import time
from urllib.parse import urlsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "broker-endpoint-fqdn-is-named-by-its-tls-certificate-san"
GROUP = "native-protocol"
SERVICES = ["mq"]

# A t3.micro ActiveMQ broker takes many minutes to reach RUNNING and to delete.
_BROKER_WAIT_S = 1500.0
_INSTANCE_TYPE = "t3.nano"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SSM_POLICY = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

# Runs on the instance inside the broker's VPC: opens TLS to each target and prints the
# certificate's subjectAltName DNS entries. The identity is read, not verified, so no CA is needed.
_PROBE = '''
import json, socket, ssl, sys, _ssl

def dns_names(host, port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=20) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    with open("/tmp/peer.pem", "w") as fh:
        fh.write(ssl.DER_cert_to_PEM_cert(der))
    decoded = _ssl._test_decode_cert("/tmp/peer.pem")
    return [v for k, v in decoded.get("subjectAltName", ()) if k == "DNS"]

out = []
for host, port in json.loads(sys.argv[1]):
    try:
        out.append({"host": host, "port": port, "dns": dns_names(host, port)})
    except OSError as exc:
        out.append({"host": host, "port": port, "error": repr(exc)})
print(json.dumps(out))
'''


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _san_names(host: str, names: list[str]) -> bool:
    """RFC 6125 match: an exact dNSName, or a wildcard standing for the whole left-most label."""
    host = host.lower().rstrip(".")
    for name in (n.lower().rstrip(".") for n in names):
        if name == host:
            return True
        if name.startswith("*.") and "." in host and host.split(".", 1)[1] == name[2:]:
            return True
    return False


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s to 30 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last={value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _delete_profile_and_role(iam, name: str) -> None:
    """Remove the role from its instance profile, then delete both; absent parts are done."""
    steps = (
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        lambda: iam.delete_instance_profile(InstanceProfileName=name),
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_SSM_POLICY),
        lambda: iam.delete_role(RoleName=name),
    )
    for step in steps:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the instance and wait until it is gone, so its profile is deleted after it."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _poll(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
        ["Instances"][0]["State"]["Name"],
        lambda s: s == "terminated",
        f"termination of instance {instance_id}",
        max(30.0, min(600.0, _left(ctx, 900.0) - 60.0)),
    )


def _delete_broker(mq, broker_id: str) -> None:
    try:
        mq.delete_broker(BrokerId=broker_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _delete_configuration_after_broker(ctx, mq, holder: dict, config_id: str) -> None:
    """A configuration cannot be deleted while its broker exists: wait for the broker first."""
    broker_id = holder.get("broker_id")

    def gone() -> bool:
        try:
            mq.describe_broker(BrokerId=broker_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return True
            raise
        return False

    if broker_id:
        _poll(gone, bool, f"deletion of broker {broker_id}", max(30.0, _left(ctx, 900.0) - 20.0))
    try:
        mq.delete_configuration(ConfigurationId=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _usable_subnet(ec2, net) -> str:
    """A shared-network subnet whose zone offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = [net.subnets[z] for z in net.availability_zones if z in offered]
    assert usable, f"no zone of the network offers {_INSTANCE_TYPE}; offered={sorted(offered)!r}"
    return usable[0]


def _launch(ec2, ami: str, subnet_id: str, sg_id: str, profile: str) -> str:
    """Launch the vantage instance, retrying while its new instance profile propagates."""
    for attempt in range(8):
        try:
            return ec2.run_instances(
                ImageId=ami,
                InstanceType=_INSTANCE_TYPE,
                MinCount=1,
                MaxCount=1,
                SubnetId=subnet_id,
                SecurityGroupIds=[sg_id],
                IamInstanceProfile={"Name": profile},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": t, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                                 {"Key": "Name", "Value": profile}]}
                    for t in ("instance", "volume", "network-interface")
                ],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
        time.sleep(2.0 * 2**attempt if attempt < 4 else 30.0)
    raise AssertionError("unreachable")


def _run_probe(ctx, ssm, instance_id: str, targets: list) -> list:
    command = "python3 - " + json.dumps(json.dumps(targets)) + " <<'PROBE'\n" + _PROBE + "PROBE\n"
    command_id = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName="AWS-RunShellScript",
        Parameters={"commands": [command]},
        TimeoutSeconds=120,
    )["Command"]["CommandId"]

    def read():
        try:
            return ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return {"Status": "Pending"}
            raise

    result = _poll(
        read,
        lambda r: r["Status"] in ("Success", "Failed", "Cancelled", "TimedOut"),
        "the certificate probe's completion",
        max(60.0, min(300.0, _left(ctx, 900.0) - 120.0)),
    )
    assert result["Status"] == "Success", (
        f"the probe ended {result['Status']!r}: {result.get('StandardErrorContent', '')[-400:]!r}"
    )
    return json.loads(result["StandardOutputContent"].strip().splitlines()[-1])


# The default security group admits traffic from its own members, which places the instance
# and the broker on one private path without opening any port.
@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:representation",
    "depends:aws-managed-policy:AmazonSSMManagedInstanceCore",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """The TLS certificate a running ActiveMQ broker presents names, in its subjectAltName, the
    host of the endpoint and console URL that DescribeBroker returns, so clients verifying by FQDN
    connect.

    Reference: https://docs.aws.amazon.com/amazon-mq/latest/developer-guide/amazon-mq-certificates.html
    """
    mq = ctx.client("mq")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    sg_id = net.security_group_id
    subnet_id = _usable_subnet(ec2, net)
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", ami), f"the AL2023 parameter holds {ami!r}"

    base = ctx.unique_name("sim2real-mqsan-")
    configuration = mq.create_configuration(
        EngineType="ACTIVEMQ", EngineVersion="5.19", Name=f"{base}-cfg", Tags={"sim2real": CHECK}
    )
    config_id = configuration["Id"]
    holder: dict = {}
    ctx.on_cleanup(lambda cid=config_id: _delete_configuration_after_broker(ctx, mq, holder, cid))

    profile = f"{base}-vantage"[:64]
    ctx.on_cleanup(lambda p=profile: _delete_profile_and_role(iam, p))
    iam.create_role(
        RoleName=profile,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    iam.attach_role_policy(RoleName=profile, PolicyArn=_SSM_POLICY)
    iam.create_instance_profile(
        InstanceProfileName=profile, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=profile)

    instance_id = _launch(ec2, ami, subnet_id, sg_id, profile)
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ctx, ec2, iid))

    created = mq.create_broker(
        BrokerName=base,
        Configuration={"Id": config_id, "Revision": configuration["LatestRevision"]["Revision"]},
        DeploymentMode="SINGLE_INSTANCE",
        EngineType="ACTIVEMQ",
        EngineVersion="5.19",
        AutoMinorVersionUpgrade=True,
        HostInstanceType="mq.t3.micro",
        PubliclyAccessible=False,
        SubnetIds=[subnet_id],
        SecurityGroups=[sg_id],
        Users=[{"Username": ctx.unique_name("mqadmin"), "Password": "S2r-" + secrets.token_hex(12)}],
        Tags={"sim2real": CHECK},
    )
    broker_id = created["BrokerId"]
    holder["broker_id"] = broker_id
    ctx.on_cleanup(lambda bid=broker_id: _delete_broker(mq, bid))
    assert re.fullmatch(
        rf"arn:[^:]+:mq:{re.escape(ctx.region)}:{ctx.account}:broker:{re.escape(base)}:{re.escape(broker_id)}",
        created["BrokerArn"],
    ), f"broker ARN has shape {created['BrokerArn']!r}"

    running = _poll(
        lambda: mq.describe_broker(BrokerId=broker_id),
        lambda d: d["BrokerState"] in ("RUNNING", "CREATION_FAILED"),
        f"broker {broker_id} RUNNING",
        max(60.0, min(_BROKER_WAIT_S, _left(ctx, 1800.0) - 400.0)),
    )
    assert running["BrokerState"] == "RUNNING", f"broker ended in {running['BrokerState']!r}"

    instances = running["BrokerInstances"]
    assert len(instances) == 1, f"a single-instance broker reported {len(instances)} instances"
    endpoints = instances[0]["Endpoints"]
    openwire = [e for e in endpoints if urlsplit(e).scheme == "ssl"]
    assert len(openwire) == 1, f"expected one ssl:// OpenWire endpoint among {endpoints!r}"
    targets = []
    for url in (openwire[0], instances[0]["ConsoleURL"]):
        parts = urlsplit(url)
        assert parts.hostname and parts.port, f"endpoint {url!r} has no host and port"
        targets.append([parts.hostname, parts.port])

    online = _poll(
        lambda: ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [instance_id]}]
        )["InstanceInformationList"],
        lambda info: bool(info) and info[0]["PingStatus"] == "Online",
        "the vantage instance registering with Systems Manager",
        max(60.0, min(600.0, _left(ctx, 900.0) - 300.0)),
    )
    assert online[0]["PingStatus"] == "Online", f"the vantage reports {online!r}"

    answers = _run_probe(ctx, ssm, instance_id, targets)
    assert [[a["host"], a["port"]] for a in answers] == targets, (
        f"the probe answered for {answers!r}, expected {targets!r}"
    )
    for answer in answers:
        assert "error" not in answer, f"TLS to {answer['host']}:{answer['port']} failed: {answer}"
        assert answer["dns"], f"the certificate on port {answer['port']} carries no DNS SAN entry"
        assert _san_names(answer["host"], answer["dns"]), (
            f"the certificate on port {answer['port']} names {answer['dns']!r}, "
            f"none of which matches the published host {answer['host']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
