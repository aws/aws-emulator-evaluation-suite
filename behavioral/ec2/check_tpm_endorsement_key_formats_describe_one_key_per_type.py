"""tpm-endorsement-key-formats-describe-one-key-per-type."""
from __future__ import annotations

import base64
import re
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tpm-endorsement-key-formats-describe-one-key-per-type"
GROUP = "nitrotpm"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.small"
# A public Windows Server image preconfigured for NitroTPM and UEFI boot, resolved at launch.
_IMAGE = "resolve:ssm:/aws/service/ami-windows-latest/TPM-Windows_Server-2022-English-Core-Base"
_RSA_OID = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1 rsaEncryption
_EC_OID = bytes.fromhex("2a8648ce3d0201")  # 1.2.840.10045.2.1 id-ecPublicKey
_P384_OID = bytes.fromhex("2b81040022")  # 1.3.132.0.34 secp384r1
_TPM_ALG_RSA, _TPM_ALG_ECC, _TPM_ALG_NULL, _TPM_ECC_NIST_P384 = 0x0001, 0x0023, 0x0010, 0x0004


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _der(buf: bytes, at: int) -> tuple:
    """(tag, content start, content end) of the DER element starting at ``at``."""
    tag, first = buf[at], buf[at + 1]
    if first < 0x80:
        return tag, at + 2, at + 2 + first
    width = first & 0x7F
    size = int.from_bytes(buf[at + 2:at + 2 + width], "big")
    return tag, at + 2 + width, at + 2 + width + size


def _children(buf: bytes, start: int, end: int) -> list:
    out = []
    while start < end:
        tag, lo, hi = _der(buf, start)
        out.append((tag, buf[lo:hi], lo))
        start = hi
    return out


def _spki(blob: bytes) -> tuple:
    """(algorithm OID, parameters element, public key bits) of a DER SubjectPublicKeyInfo."""
    tag, lo, hi = _der(blob, 0)
    assert (tag, hi) == (0x30, len(blob)), f"the DER key is not one SEQUENCE: tag {tag:#x}, {hi} of {len(blob)} bytes"
    (alg_tag, alg, _), (bits_tag, bits, _) = _children(blob, lo, hi)
    assert (alg_tag, bits_tag) == (0x30, 0x03), f"SubjectPublicKeyInfo holds tags {alg_tag:#x}, {bits_tag:#x}"
    parts = _children(alg, 0, len(alg))
    assert parts[0][0] == 0x06, f"the algorithm identifier opens with tag {parts[0][0]:#x}"
    assert bits[0] == 0, f"the public key BIT STRING has {bits[0]} unused bits"
    return parts[0][1], parts[1], bits[1:]


def _tpm2b(buf: bytes, at: int) -> tuple:
    size = struct.unpack_from(">H", buf, at)[0]
    return buf[at + 2:at + 2 + size], at + 2 + size


def _tpmt_head(buf: bytes) -> tuple:
    """(type, offset of the scheme) of a TPMT_PUBLIC; the offset skips nameAlg, objectAttributes,
    authPolicy and the symmetric definition, none of which is returned.
    """
    kind = struct.unpack_from(">H", buf, 0)[0]
    _, at = _tpm2b(buf, 8)
    symmetric = struct.unpack_from(">H", buf, at)[0]
    at += 2 if symmetric == _TPM_ALG_NULL else 6
    return kind, at


def _scheme(buf: bytes, at: int) -> int:
    alg = struct.unpack_from(">H", buf, at)[0]
    return at + (2 if alg == _TPM_ALG_NULL else 4)


def _ek(ec2, instance_id: str, key_type: str, key_format: str, budget_s: float) -> tuple:
    """(response, decoded key) once the endorsement key is served; raise when it never is."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = ec2.get_instance_tpm_ek_pub(InstanceId=instance_id, KeyType=key_type, KeyFormat=key_format)
            if got.get("KeyValue"):
                return got, base64.b64decode(got["KeyValue"], validate=True)
            pending = f"an answer without KeyValue: {sorted(got)!r}"
        except ClientError as exc:
            # The endorsement key record of a freshly started instance may not be published yet.
            if exc.response["Error"]["Code"] != "InstanceTpmEkPub.NotFound":
                raise
            pending = exc.response["Error"]["Code"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no {key_type}/{key_format} endorsement key within {budget_s:.0f}s; last {pending}")
        time.sleep(2)


def _network(ec2, ctx) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=_tags("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0], TagSpecifications=_tags("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    return subnet_id


def _state(ec2, instance_id: str) -> str:
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0]["State"]["Name"] if found else "absent"


def _until_state(ec2, instance_id: str, wanted: str, budget_s: float) -> None:
    """Poll the instance until it reaches ``wanted``; raise when it does not within the budget."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            state = _state(ec2, instance_id)
        except ClientError as exc:
            # A just-launched instance may not be visible to DescribeInstances yet.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            state = "not yet visible"
        if state == wanted:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the instance is {state!r}, not {wanted!r}, after {budget_s:.0f}s")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated", 450.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetInstanceTpmEkPub echoes InstanceId, KeyType and KeyFormat beside KeyValue; its der and
    tpmt answers encode the same RSA-2048 and the same NIST P-384 endorsement key.
    """
    ec2 = ctx.client("ec2")
    subnet_id = _network(ec2, ctx)
    launched = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_tags("instance") + _tags("volume"),
    )["Instances"][0]
    instance_id = launched["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), "the launched instance id is off its form"

    left = ctx.time_left()
    left = 1200.0 if left is None else left
    budget_s = max(30.0, min(600.0, left - 700.0))
    _until_state(ec2, instance_id, "running", budget_s)

    keys = {}
    for key_type in ("rsa-2048", "ecc-sec-p384"):
        for key_format in ("der", "tpmt"):
            got, blob = _ek(ec2, instance_id, key_type, key_format, budget_s)
            echoed = (got.get("InstanceId") == instance_id, got.get("KeyType"), got.get("KeyFormat"))
            assert echoed == (True, key_type, key_format), (
                f"a {key_type}/{key_format} request echoed (own instance, type, format) = {echoed!r}"
            )
            keys[key_type, key_format] = blob

    oid, params, rsa_bits = _spki(keys["rsa-2048", "der"])
    assert (oid, params[0]) == (_RSA_OID, 0x05), f"the RSA DER key names algorithm {oid.hex()} with tag {params[0]:#x}"
    tag, lo, hi = _der(rsa_bits, 0)
    assert (tag, hi) == (0x30, len(rsa_bits)), f"the RSAPublicKey is not one SEQUENCE: tag {tag:#x}"
    (modulus_tag, modulus, _), (exponent_tag, exponent, _) = _children(rsa_bits, lo, hi)
    assert (modulus_tag, exponent_tag) == (0x02, 0x02), (
        f"the RSAPublicKey holds tags {modulus_tag:#x}, {exponent_tag:#x}, not two INTEGERs"
    )
    modulus = modulus.lstrip(b"\x00")
    assert len(modulus) * 8 == 2048, f"the RSA DER modulus is {len(modulus) * 8} bits"

    rsa_tpmt = keys["rsa-2048", "tpmt"]
    kind, at = _tpmt_head(rsa_tpmt)
    assert kind == _TPM_ALG_RSA, f"the rsa-2048 TPMT_PUBLIC names algorithm {kind:#06x}"
    at = _scheme(rsa_tpmt, at)
    key_bits, tpm_exponent = struct.unpack_from(">HI", rsa_tpmt, at)
    tpm_modulus, _ = _tpm2b(rsa_tpmt, at + 6)
    assert key_bits == 2048, f"the TPMT_PUBLIC declares {key_bits} key bits"
    assert tpm_modulus == modulus, "the tpmt and der answers carry different RSA moduli"
    assert (tpm_exponent or 65537) == int.from_bytes(exponent, "big"), (
        f"the tpmt exponent {tpm_exponent} differs from the der exponent {int.from_bytes(exponent, 'big')}"
    )

    oid, params, point = _spki(keys["ecc-sec-p384", "der"])
    assert (oid, params[1]) == (_EC_OID, _P384_OID), (
        f"the ECC DER key names algorithm {oid.hex()} on curve {params[1].hex()}"
    )
    assert (point[0], len(point)) == (0x04, 97), f"the P-384 point opens {point[0]:#x} and is {len(point)} bytes"

    ecc_tpmt = keys["ecc-sec-p384", "tpmt"]
    kind, at = _tpmt_head(ecc_tpmt)
    assert kind == _TPM_ALG_ECC, f"the ecc-sec-p384 TPMT_PUBLIC names algorithm {kind:#06x}"
    at = _scheme(ecc_tpmt, at)
    curve = struct.unpack_from(">H", ecc_tpmt, at)[0]
    assert curve == _TPM_ECC_NIST_P384, f"the TPMT_PUBLIC names curve {curve:#06x}"
    at = _scheme(ecc_tpmt, at + 2)
    x, at = _tpm2b(ecc_tpmt, at)
    y, _ = _tpm2b(ecc_tpmt, at)
    assert b"\x04" + x + y == point, "the tpmt and der answers carry different P-384 points"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
