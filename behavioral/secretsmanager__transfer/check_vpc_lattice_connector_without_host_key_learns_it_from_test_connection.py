"""vpc-lattice-connector-without-host-key-learns-it-from-test-connection."""
from __future__ import annotations

import base64
import hashlib
import json
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "vpc-lattice-connector-without-host-key-learns-it-from-test-connection"
GROUP = "connectivity"
SERVICES = ["secretsmanager", "transfer"]

_CIDR = "10.73.0.0/16"
_TRANSFER_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "transfer.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _budget(ctx, cap_s: float) -> float:
    """``cap_s`` bounded by what the runner leaves this check, keeping room for teardown."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _poll(read, done, *, what: str, budget_s: float):
    """Read until ``done(value)``; reads first, then backs off from 2 s; raises on timeout."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() + delay > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; last: {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _gone(read, not_found: str, *, what: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ``not_found``."""
    def probe():
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return True
            raise
        return False

    _poll(probe, bool, what=what, budget_s=budget_s)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_conflict(fn, *codes: str, attempts: int = 10) -> None:
    """Call ``fn`` until it stops answering one of ``codes``, which mean a holder still detaches."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 90.0)


def _fingerprint(openssh_key: str) -> str:
    """The ``SHA256:<base64>`` form OpenSSH prints for a public key line."""
    blob = base64.b64decode(openssh_key.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _rsa_pair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()).decode()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                           serialization.PublicFormat.OpenSSH).decode()
    return private, public


def _role(ctx, iam, name: str, statements: list) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRANSFER_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="access"),
                             "NoSuchEntity"))
    return arn


def _test(transfer, connector_id: str) -> dict:
    """TestConnection until it reports the server's host key: the access role and the new path to
    the server's SSH listener settle after the connector is ACTIVE."""
    result = {}
    delay = 2.0
    for _ in range(10):
        result = transfer.test_connection(ConnectorId=connector_id)
        if result.get("SftpConnectionDetails", {}).get("HostKey"):
            return result
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    return result


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A VPC Lattice SFTP connector created with no trusted host key gets the server's key from
    TestConnection; trusting another key is refused, and trusting that one lets the connector sign
    in with the private key its Secrets Manager secret holds.

    Reference: https://docs.aws.amazon.com/transfer/latest/userguide/create-vpc-sftp-connector-procedure.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sm = ctx.client("secretsmanager")
    transfer = ctx.client("transfer")
    lattice = ctx.client("vpc-lattice")
    base = ctx.unique_name("sim2real-xsvc-sftp-")
    tag_spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": base}, {"Key": "sim2real", "Value": CHECK}]}]

    zones = sorted(
        (z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]))
    assert len(zones) >= 2, f"the resource gateway needs two Availability Zones, found {zones!r}"

    vpc_id = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_conflict(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "DependencyViolation"), "InvalidVpcID.NotFound"))
    subnets = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.73.{index + 1}.0/24",
                                AvailabilityZone=zone,
                                TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _retry_conflict(
            lambda: ec2.delete_subnet(SubnetId=s), "DependencyViolation"),
            "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    groups = {}
    for role_name in ("server", "gateway"):
        gid = ec2.create_security_group(GroupName=f"{base}-{role_name}", VpcId=vpc_id,
                                        Description=f"sim2real {role_name} group",
                                        TagSpecifications=tag_spec("security-group"))["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: _retry_conflict(
            lambda: ec2.delete_security_group(GroupId=g), "DependencyViolation"),
            "InvalidGroup.NotFound"))
        groups[role_name] = gid
    ec2.authorize_security_group_ingress(GroupId=groups["server"], IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": _CIDR}]}])
    # Interface ENIs of the endpoint and the gateway detach after their owners are deleted.
    ctx.on_cleanup(lambda: _poll(
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"],
        lambda enis: not enis, what="the VPC's network interfaces to detach",
        budget_s=_budget(ctx, 900)))

    bucket = base
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    private_pem, public_line = _rsa_pair()
    user = "connector-user"
    secret_arn = sm.create_secret(
        Name=f"{base}-login", SecretString=json.dumps({"Username": user, "PrivateKey": private_pem}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["ARN"]
    ctx.on_cleanup(_teardown(lambda: sm.delete_secret(SecretId=secret_arn,
                                                      ForceDeleteWithoutRecovery=True),
                             "ResourceNotFoundException"))

    user_role = _role(ctx, iam, f"{base}-user"[:64], [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}])
    access_role = _role(ctx, iam, f"{base}-conn"[:64], [
        {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": secret_arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"}])

    server_id = transfer.create_server(
        EndpointType="VPC", Protocols=["SFTP"], IdentityProviderType="SERVICE_MANAGED", Domain="S3",
        EndpointDetails={"VpcId": vpc_id, "SubnetIds": [subnets[0]],
                         "SecurityGroupIds": [groups["server"]]},
        Tags=[{"Key": "sim2real", "Value": CHECK}])["ServerId"]

    def _delete_server():
        transfer.delete_server(ServerId=server_id)
        _gone(lambda: transfer.describe_server(ServerId=server_id), "ResourceNotFoundException",
              what="the server to be deleted", budget_s=_budget(ctx, 900))

    ctx.on_cleanup(_teardown(_delete_server, "ResourceNotFoundException"))
    server = _poll(lambda: transfer.describe_server(ServerId=server_id)["Server"],
                   lambda s: s["State"] == "ONLINE", what="the server to come ONLINE",
                   budget_s=_budget(ctx, 1200))
    transfer.create_user(ServerId=server_id, UserName=user, Role=user_role,
                         HomeDirectory=f"/{bucket}", SshPublicKeyBody=public_line)
    ctx.on_cleanup(_teardown(lambda: transfer.delete_user(ServerId=server_id, UserName=user),
                             "ResourceNotFoundException"))

    endpoint_id = server["EndpointDetails"]["VpcEndpointId"]
    eni_ids = _poll(
        lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]
        .get("NetworkInterfaceIds", []),
        bool, what="the server endpoint's network interface", budget_s=_budget(ctx, 300))
    server_ip = ec2.describe_network_interfaces(
        NetworkInterfaceIds=eni_ids[:1])["NetworkInterfaces"][0]["PrivateIpAddress"]

    gateway_id = lattice.create_resource_gateway(
        name=f"{base}-rgw", vpcIdentifier=vpc_id, subnetIds=subnets,
        securityGroupIds=[groups["gateway"]], ipAddressType="IPV4",
        tags={"sim2real": CHECK})["id"]

    def _delete_gateway():
        _retry_conflict(lambda: lattice.delete_resource_gateway(resourceGatewayIdentifier=gateway_id),
                        "ConflictException", "ValidationException")
        _gone(lambda: lattice.get_resource_gateway(resourceGatewayIdentifier=gateway_id),
              "ResourceNotFoundException", what="the resource gateway to be deleted",
              budget_s=_budget(ctx, 900))

    ctx.on_cleanup(_teardown(_delete_gateway, "ResourceNotFoundException"))
    _poll(lambda: lattice.get_resource_gateway(resourceGatewayIdentifier=gateway_id)["status"],
          lambda s: s == "ACTIVE", what="the resource gateway to become ACTIVE",
          budget_s=_budget(ctx, 900))

    config = lattice.create_resource_configuration(
        name=f"{base}-rcfg", type="SINGLE", protocol="TCP", portRanges=["22"],
        resourceGatewayIdentifier=gateway_id,
        resourceConfigurationDefinition={"ipResource": {"ipAddress": server_ip}},
        tags={"sim2real": CHECK})
    config_id = config["id"]

    def _delete_config():
        _retry_conflict(
            lambda: lattice.delete_resource_configuration(resourceConfigurationIdentifier=config_id),
            "ConflictException", "ValidationException")
        _gone(lambda: lattice.get_resource_configuration(resourceConfigurationIdentifier=config_id),
              "ResourceNotFoundException", what="the resource configuration to be deleted",
              budget_s=_budget(ctx, 600))

    ctx.on_cleanup(_teardown(_delete_config, "ResourceNotFoundException"))
    _poll(lambda: lattice.get_resource_configuration(
        resourceConfigurationIdentifier=config_id)["status"],
        lambda s: s == "ACTIVE", what="the resource configuration to become ACTIVE",
        budget_s=_budget(ctx, 600))

    connector_id = transfer.create_connector(
        AccessRole=access_role, SftpConfig={"UserSecretId": secret_arn},
        EgressConfig={"VpcLattice": {"ResourceConfigurationArn": config["arn"], "PortNumber": 22}},
        Tags=[{"Key": "sim2real", "Value": CHECK}])["ConnectorId"]

    def _delete_connector():
        transfer.delete_connector(ConnectorId=connector_id)
        _gone(lambda: transfer.describe_connector(ConnectorId=connector_id),
              "ResourceNotFoundException", what="the connector to be deleted",
              budget_s=_budget(ctx, 600))

    ctx.on_cleanup(_teardown(_delete_connector, "ResourceNotFoundException"))

    def _connector():
        found = transfer.describe_connector(ConnectorId=connector_id)["Connector"]
        if found["Status"] == "ERRORED":
            raise AssertionError(f"the connector failed to provision: {found.get('ErrorMessage')!r}")
        return found

    described = _poll(_connector, lambda c: c["Status"] == "ACTIVE",
                      what="the connector to become ACTIVE", budget_s=_budget(ctx, 1200))
    assert described["EgressType"] == "VPC_LATTICE", (
        f"the connector reports egress type {described['EgressType']!r}, expected 'VPC_LATTICE'")
    assert described["SftpConfig"].get("TrustedHostKeys", []) == [], (
        f"a connector created with no host key reports {described['SftpConfig']!r}")
    assert described["SftpConfig"]["UserSecretId"] == secret_arn, (
        "the connector does not name the secret it was created with")

    learned = _test(transfer, connector_id)
    host_key = learned.get("SftpConnectionDetails", {}).get("HostKey", "")
    assert host_key.startswith("ssh-"), (
        f"TestConnection returned no SSH host key: {learned.get('Status')!r} "
        f"{learned.get('StatusMessage')!r}")
    assert (learned["Status"], learned["StatusMessage"]) == ("ERROR", "No TrustedHostKeys provided."), (
        f"TestConnection with no trusted key answered {learned['Status']!r} "
        f"{learned['StatusMessage']!r}")
    # The server prints its fingerprint with base64 padding, OpenSSH without.
    server_prints = {k["Fingerprint"].rstrip("=") for k in
                     transfer.list_host_keys(ServerId=server_id).get("HostKeys", [])}
    server_prints.add(
        transfer.describe_server(ServerId=server_id)["Server"]["HostKeyFingerprint"].rstrip("="))
    assert _fingerprint(host_key) in server_prints, (
        f"the learned key's fingerprint {_fingerprint(host_key)!r} is none of the server's "
        f"{sorted(server_prints)!r}")

    _, foreign_line = _rsa_pair()
    transfer.update_connector(ConnectorId=connector_id, SftpConfig={
        "UserSecretId": secret_arn, "TrustedHostKeys": [foreign_line]})
    refused = transfer.test_connection(ConnectorId=connector_id)
    assert (refused["Status"], refused["StatusMessage"]) == (
        "ERROR", "The server key did not match any of the TrustedHostKeys."), (
        f"a connector trusting only another key answered {refused['Status']!r} "
        f"{refused['StatusMessage']!r}")
    assert refused.get("SftpConnectionDetails", {}).get("HostKey") == host_key, (
        "the refused test did not report the same server host key")

    transfer.update_connector(ConnectorId=connector_id, SftpConfig={
        "UserSecretId": secret_arn, "TrustedHostKeys": [host_key]})
    trusted = transfer.describe_connector(ConnectorId=connector_id)["Connector"]["SftpConfig"]
    assert trusted["TrustedHostKeys"] == [host_key], (
        f"the connector trusts {len(trusted['TrustedHostKeys'])} key(s), not the one learned")
    again = transfer.test_connection(ConnectorId=connector_id)
    assert (again["Status"], again["StatusMessage"]) == ("OK", "Connection succeeded"), (
        f"TestConnection with the learned key trusted answered {again['Status']!r} "
        f"{again['StatusMessage']!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
