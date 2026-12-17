"""delete-resource-json-identifier-naming-two-identifiers-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from behavioral_harness import tags

CHECK = "delete-resource-json-identifier-naming-two-identifiers-rejected"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

TYPE_NAME = "AWS::EC2::KeyPair"
ENDED = frozenset({"SUCCESS", "FAILED", "CANCEL_COMPLETE"})


def _ssh_public_key() -> str:
    """OpenSSH text of a new ed25519 public key."""
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
        .decode()
    )


def _await(cc, token: str, within_s: float) -> dict:
    """Poll GetResourceRequestStatus until the request has ended; raise when within_s runs out."""
    until = time.monotonic() + within_s
    while True:
        ev = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if ev["OperationStatus"] in ENDED:
            return ev
        if time.monotonic() > until:
            raise AssertionError(f"request {token} has not ended after {within_s}s: {ev!r}")
        time.sleep(2)


def _denial(call) -> tuple[str, str]:
    """Code and message of the error call() raises; raise if it returns."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was not refused; it returned {reply!r}")


def _identifier_pointers(cfn) -> str:
    """The identifier list the refusal names: secondary identifiers first, then the primary."""
    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=TYPE_NAME)["Schema"])
    groups = list(schema.get("additionalIdentifiers", [])) + [schema["primaryIdentifier"]]
    return "[" + ", ".join("[" + ", ".join(g) + "]" for g in groups) + "]"


def _pair_ids(ec2, name: str) -> list:
    """KeyPairIds EC2 lists under the name; empty once the key pair is gone."""
    try:
        return [k["KeyPairId"] for k in ec2.describe_key_pairs(KeyNames=[name])["KeyPairs"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidKeyPair.NotFound":
            return []
        raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteResource refuses a JSON identifier naming both the primary and a secondary identifier
    with ValidationException; the key pair survives until a one-identifier delete.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    ec2 = ctx.client("ec2")
    cfn = ctx.client("cloudformation")
    left = ctx.time_left()
    within = 120.0 if left is None else max(20.0, min(120.0, left / 3))

    name = ctx.unique_name("sim2real-cc-twoid-")
    first = cc.create_resource(
        TypeName=TYPE_NAME,
        DesiredState=json.dumps({
            "KeyName": name,
            "PublicKeyMaterial": _ssh_public_key(),
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )["ProgressEvent"]
    # DeleteKeyPair is idempotent, so this also runs cleanly after the delete below.
    ctx.on_cleanup(lambda: ec2.delete_key_pair(KeyName=name))
    created = _await(cc, first["RequestToken"], within)
    assert created["OperationStatus"] == "SUCCESS", (
        f"the key pair create ended {created['OperationStatus']!r}: {created.get('StatusMessage')!r}"
    )
    ids = _pair_ids(ec2, name)
    assert len(ids) == 1, f"EC2 lists KeyPairIds {ids!r} under {name!r}, expected one"
    pair_id = ids[0]
    assert re.fullmatch(r"key-[0-9a-f]{17}", pair_id), f"EC2 names KeyPairId {pair_id!r}"

    code, message = _denial(
        lambda: cc.delete_resource(
            TypeName=TYPE_NAME, Identifier=json.dumps({"KeyName": name, "KeyPairId": pair_id})
        )
    )
    assert (code, message) == (
        "ValidationException",
        "When specifying the identifier as JSON, you must specify exactly one identifier from "
        f"{_identifier_pointers(cfn)}, and no additional properties can be specified",
    ), f"a two-identifier DeleteResource was answered {code!r} / {message!r}"

    survivors = _pair_ids(ec2, name)
    assert survivors == [pair_id], (
        f"after the refused delete EC2 lists {survivors!r}, expected the key pair to remain"
    )
    read = cc.get_resource(TypeName=TYPE_NAME, Identifier=name)["ResourceDescription"]
    assert json.loads(read["Properties"]).get("KeyPairId") == pair_id, (
        f"GetResource after the refused delete reads {read['Properties']!r}"
    )

    # The same delete with exactly one identifier is accepted and removes the key pair.
    accepted = cc.delete_resource(
        TypeName=TYPE_NAME, Identifier=json.dumps({"KeyPairId": pair_id})
    )["ProgressEvent"]
    ended = _await(cc, accepted["RequestToken"], within)
    assert (ended["Operation"], ended["OperationStatus"], ended["Identifier"]) == (
        "DELETE", "SUCCESS", name
    ), f"the one-identifier delete ended {ended!r}"
    remaining = _pair_ids(ec2, name)
    until = time.monotonic() + within
    while remaining and time.monotonic() < until:
        time.sleep(2)
        remaining = _pair_ids(ec2, name)
    assert remaining == [], f"EC2 still lists {remaining!r} under {name!r} after the delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
