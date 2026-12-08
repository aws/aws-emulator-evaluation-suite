"""update-host-key-description-keeps-key-identity."""
from __future__ import annotations

import base64
import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-host-key-description-keeps-key-identity"
GROUP = "host-keys"
SERVICES = ["transfer"]

_SERVER_ID = re.compile(r"^s-[0-9a-f]{17}$")
_HOST_KEY_ID = re.compile(r"^hostkey-[0-9a-f]{17}$")
_SERVER_ONLINE_WAIT_S = 900.0
_SERVER_GONE_WAIT_S = 600.0
_ENDPOINT_GONE_WAIT_S = 600.0
_ENI_GONE_WAIT_S = 600.0


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, bounded by the runner's remaining time, never under 10 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 10.0))


def _error(fn):
    """(code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _ed25519_host_key():
    """A fresh OpenSSH-format private key and the SHA256 fingerprint of its public half."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private_text = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_line = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    blob = base64.b64decode(public_line.split()[1])
    # Transfer keeps the base64 padding that ssh-keygen strips.
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
    return private_text, f"SHA256:{digest}"


def _private_network(ctx, gate: dict):
    """A VPC with one subnet; their deletes run only once the server and its endpoint are gone."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-hk-")

    def tag_spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]

    def _delete_vpc(vid=vpc_id):
        if not gate["server_gone"]:
            raise AssertionError(f"VPC {vid} left in place: the server inside it was not confirmed deleted")
        try:
            ec2.delete_vpc(VpcId=vid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
                raise

    ctx.on_cleanup(_delete_vpc)
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), "CreateVpc returned a VpcId that is not vpc- plus 8 to 17 hex digits"

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reports no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0], TagSpecifications=tag_spec("subnet")
    )["Subnet"]["SubnetId"]

    def _delete_subnet(sid=subnet_id):
        if not gate["server_gone"]:
            raise AssertionError(f"subnet {sid} left in place: the server inside it was not confirmed deleted")
        deadline = time.monotonic() + _budget_s(ctx, _ENI_GONE_WAIT_S)
        while True:
            enis = ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [sid]}])[
                "NetworkInterfaces"
            ]
            if not enis:
                break
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"subnet {sid} still holds {len(enis)} network interface(s) "
                    f"{[e['NetworkInterfaceId'] for e in enis]!r}; left in place"
                )
            time.sleep(2.0)
        try:
            ec2.delete_subnet(SubnetId=sid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
                raise

    ctx.on_cleanup(_delete_subnet)
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        "CreateSubnet returned a SubnetId that is not subnet- plus 8 to 17 hex digits"
    )
    return vpc_id, subnet_id


def _delete_server_and_wait(ctx, server_id: str, gate: dict) -> None:
    """Delete the server, wait until it and the VPC endpoint it placed are gone, then open the gate."""
    tf = ctx.client("transfer")
    ec2 = ctx.client("ec2")
    endpoint_id = None
    try:
        endpoint_id = tf.describe_server(ServerId=server_id)["Server"].get("EndpointDetails", {}).get("VpcEndpointId")
        tf.delete_server(ServerId=server_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _budget_s(ctx, _SERVER_GONE_WAIT_S)
    state = None
    while True:
        try:
            state = tf.describe_server(ServerId=server_id)["Server"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                break
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"server {server_id} still reads State={state!r} after its delete")
        time.sleep(2.0)
    if endpoint_id:
        deadline = time.monotonic() + _budget_s(ctx, _ENDPOINT_GONE_WAIT_S)
        while True:
            try:
                found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
                    break
                raise
            ep_state = found[0]["State"].lower() if found else "deleted"
            if ep_state == "deleted":
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"VPC endpoint {endpoint_id} still reads State={ep_state!r}")
            time.sleep(2.0)
    gate["server_gone"] = True


def _wait_online(ctx, server_id: str) -> dict:
    tf = ctx.client("transfer")
    deadline = time.monotonic() + _budget_s(ctx, _SERVER_ONLINE_WAIT_S)
    while True:
        server = tf.describe_server(ServerId=server_id)["Server"]
        if server["State"] in ("ONLINE", "START_FAILED"):
            break
        assert time.monotonic() < deadline, f"server never reached ONLINE; State={server['State']!r}"
        time.sleep(2.0)
    assert server["State"] == "ONLINE", f"server reached State={server['State']!r}, expected 'ONLINE'"
    return server


def _listed_key(tf, server_id: str, host_key_id: str):
    token = None
    while True:
        kwargs = {"ServerId": server_id, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = tf.list_host_keys(**kwargs)
        for entry in page.get("HostKeys", []):
            if entry.get("HostKeyId") == host_key_id:
                return entry
        token = page.get("NextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateHostKey replaces an imported host key's description, read back by DescribeHostKey and
    ListHostKeys, while its id, fingerprint, type and storage stay those of the imported key.
    """
    tf = ctx.client("transfer")
    gate = {"server_gone": False}
    vpc_id, subnet_id = _private_network(ctx, gate)

    server_id = tf.create_server(
        Protocols=["SFTP"],
        IdentityProviderType="SERVICE_MANAGED",
        EndpointType="VPC",
        EndpointDetails={"VpcId": vpc_id, "SubnetIds": [subnet_id]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ServerId"]
    ctx.on_cleanup(lambda sid=server_id: _delete_server_and_wait(ctx, sid, gate))
    assert _SERVER_ID.match(server_id), f"CreateServer returned ServerId {server_id!r}"
    _wait_online(ctx, server_id)

    private_text, fingerprint = _ed25519_host_key()
    first_description = ctx.unique_name("sim2real-hk-before-")
    imported = tf.import_host_key(
        ServerId=server_id,
        HostKeyBody=private_text,
        Description=first_description,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    host_key_id = imported["HostKeyId"]
    assert _HOST_KEY_ID.match(host_key_id), f"ImportHostKey returned HostKeyId {host_key_id!r}"
    assert imported["ServerId"] == server_id, f"ImportHostKey echoed ServerId {imported['ServerId']!r}"

    def _delete_key(hid=host_key_id):
        try:
            tf.delete_host_key(ServerId=server_id, HostKeyId=hid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_delete_key)

    before = tf.describe_host_key(ServerId=server_id, HostKeyId=host_key_id)["HostKey"]
    assert before["Description"] == first_description, f"imported Description read {before.get('Description')!r}"
    assert before["HostKeyFingerprint"] == fingerprint, (
        f"imported key's fingerprint {before.get('HostKeyFingerprint')!r} is not the SHA256 "
        f"fingerprint of the key's public half {fingerprint!r}"
    )

    second_description = ctx.unique_name("sim2real-hk-after-")
    updated = tf.update_host_key(ServerId=server_id, HostKeyId=host_key_id, Description=second_description)
    assert (updated["ServerId"], updated["HostKeyId"]) == (server_id, host_key_id), (
        f"UpdateHostKey answered ServerId/HostKeyId {updated.get('ServerId')!r}/{updated.get('HostKeyId')!r}, "
        "not the server and key it was given"
    )

    after = tf.describe_host_key(ServerId=server_id, HostKeyId=host_key_id)["HostKey"]
    assert after["Description"] == second_description, (
        f"DescribeHostKey after UpdateHostKey read Description {after.get('Description')!r}, "
        "not the updated description"
    )
    for field in ("Arn", "HostKeyId", "HostKeyFingerprint", "Type", "DateImported", "StorageType"):
        assert after.get(field) == before.get(field), (
            f"UpdateHostKey of the description changed {field}: {before.get(field)!r} -> {after.get(field)!r}"
        )
    assert after["Type"] == "ssh-ed25519", f"an ED25519 key reads Type {after.get('Type')!r}"
    assert after["StorageType"] == "SERVICE_MANAGED", (
        f"a key imported with no StorageType reads StorageType {after.get('StorageType')!r}"
    )

    listed = _listed_key(tf, server_id, host_key_id)
    assert listed is not None, "ListHostKeys does not list the updated host key"
    assert listed.get("Description") == second_description, (
        f"ListHostKeys lists the key with Description {listed.get('Description')!r}, not the updated one"
    )
    assert listed.get("Fingerprint") == fingerprint, f"ListHostKeys lists Fingerprint {listed.get('Fingerprint')!r}"

    tf.delete_host_key(ServerId=server_id, HostKeyId=host_key_id)
    code, message = _error(
        lambda: tf.update_host_key(ServerId=server_id, HostKeyId=host_key_id, Description=first_description)
    )
    assert (code, message) == ("ResourceNotFoundException", "Unknown host key"), (
        f"UpdateHostKey on the deleted key answered {code!r}: {message!r}"
    )
    assert _listed_key(tf, server_id, host_key_id) is None, "ListHostKeys still lists the deleted host key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
