"""secondary-identifier-as-plain-string-is-not-resolved-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from behavioral_harness import tags

CHECK = "secondary-identifier-as-plain-string-is-not-resolved-rejected"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

PAIR_TYPE = "AWS::EC2::KeyPair"
DONE_STATES = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
TOKEN_SHAPE = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _public_key() -> str:
    """An OpenSSH ed25519 public key generated for this run."""
    public = Ed25519PrivateKey.generate().public_key()
    raw = public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return raw.decode()


def _finish(cc, token: str, limit_s: float) -> dict:
    """Read the request until it is done and return its ProgressEvent."""
    stop = time.monotonic() + limit_s
    while True:
        progress = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if progress["OperationStatus"] in DONE_STATES:
            return progress
        if time.monotonic() > stop:
            raise AssertionError(f"request {token} not done after {limit_s}s: {progress!r}")
        time.sleep(2)


def _rejection(call) -> tuple[str, str]:
    """The error code and message of a refused call; success is an AssertionError."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted: {outcome!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A secondary identifier passed as a bare string is read as the primary identifier, so
    GetResource answers ResourceNotFoundException, while the same KeyPairId as JSON resolves the key.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/APIReference/API_GetResource.html
    """
    cc = ctx.client("cloudcontrol")
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    limit = 120.0 if left is None else max(20.0, min(120.0, left / 3))

    name = ctx.unique_name("sim2real-cc-plainid-")
    begun = cc.create_resource(
        TypeName=PAIR_TYPE,
        DesiredState=json.dumps({
            "KeyName": name,
            "PublicKeyMaterial": _public_key(),
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )["ProgressEvent"]
    # EC2 answers success for a key pair that is already gone.
    ctx.on_cleanup(lambda: ec2.delete_key_pair(KeyName=name))
    made = _finish(cc, begun["RequestToken"], limit)
    assert made["OperationStatus"] == "SUCCESS", (
        f"creating the key pair ended {made['OperationStatus']!r}: {made.get('StatusMessage')!r}"
    )

    listed = ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]
    assert [k["KeyName"] for k in listed] == [name], f"EC2 lists {listed!r} for {name!r}"
    pair_id = listed[0]["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", pair_id), f"EC2 reports KeyPairId {pair_id!r}"

    # Control: the identical value, wrapped as JSON, names the key pair.
    as_json = cc.get_resource(
        TypeName=PAIR_TYPE, Identifier=json.dumps({"KeyPairId": pair_id})
    )["ResourceDescription"]
    assert as_json["Identifier"] == name, (
        f"the JSON KeyPairId resolved to {as_json['Identifier']!r}, expected {name!r}"
    )

    code, message = _rejection(lambda: cc.get_resource(TypeName=PAIR_TYPE, Identifier=pair_id))
    found = re.search(rf"RequestToken: ({TOKEN_SHAPE})\)$", message)
    assert found, f"the refusal message carries no request token: {message!r}"
    assert (code, message) == (
        "ResourceNotFoundException",
        f"{PAIR_TYPE} Handler returned status FAILED: NotFound "
        f"(HandlerErrorCode: NotFound, RequestToken: {found.group(1)})",
    ), f"a bare KeyPairId as Identifier was answered {code!r} / {message!r}"

    # The refused read changed nothing: the key pair is still there under both forms.
    still = ec2.describe_key_pairs(KeyPairIds=[pair_id])["KeyPairs"]
    assert [(k["KeyName"], k["KeyPairId"]) for k in still] == [(name, pair_id)], (
        f"after the refused read EC2 lists {still!r} for KeyPairId {pair_id!r}"
    )
    again = cc.get_resource(TypeName=PAIR_TYPE, Identifier=name)["ResourceDescription"]
    assert json.loads(again["Properties"]).get("KeyPairId") == pair_id, (
        f"GetResource by KeyName now reads {again['Properties']!r}, expected KeyPairId {pair_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
