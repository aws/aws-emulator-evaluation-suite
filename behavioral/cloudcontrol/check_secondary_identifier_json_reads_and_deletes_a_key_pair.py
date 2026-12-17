"""secondary-identifier-json-reads-and-deletes-a-key-pair."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from behavioral_harness import tags

CHECK = "secondary-identifier-json-reads-and-deletes-a-key-pair"
GROUP = "identifiers"
SERVICES = ["cloudcontrol"]

KEY_TYPE = "AWS::EC2::KeyPair"
FINISHED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _openssh_public_key() -> str:
    """A fresh ed25519 public key in OpenSSH form, so no private key is ever stored by AWS."""
    key = Ed25519PrivateKey.generate().public_key()
    return key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def _settled(cc, token: str, budget_s: float) -> dict:
    """The ProgressEvent of a request once it reports a finished status; raises at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in FINISHED:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request {token} still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; an accepted call raises with what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {answer!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A secondary identifier given as JSON resolves the same key pair for GetResource and
    DeleteResource, both answering with the primary identifier, and the delete removes the key.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-identifier.html
    """
    cc = ctx.client("cloudcontrol")
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(20.0, min(120.0, left / 4))

    key_name = ctx.unique_name("sim2real-cc-secid-")
    started = cc.create_resource(
        TypeName=KEY_TYPE,
        DesiredState=json.dumps({
            "KeyName": key_name,
            "PublicKeyMaterial": _openssh_public_key(),
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
    )["ProgressEvent"]
    # DeleteKeyPair succeeds on an absent key, so this is safe after the check's own delete.
    ctx.on_cleanup(lambda: ec2.delete_key_pair(KeyName=key_name))
    created = _settled(cc, started["RequestToken"], budget)
    assert created["OperationStatus"] == "SUCCESS", (
        f"the key pair create ended {created['OperationStatus']!r}: {created.get('StatusMessage')!r}"
    )
    assert created["Identifier"] == key_name, (
        f"the create reports Identifier {created['Identifier']!r}, expected the KeyName {key_name!r}"
    )

    native = ec2.describe_key_pairs(KeyNames=[key_name])["KeyPairs"]
    assert len(native) == 1, f"EC2 lists {len(native)} key pairs named {key_name!r}, expected 1"
    key_id = native[0]["KeyPairId"]
    assert re.fullmatch(r"key-[0-9a-f]{17}", key_id), f"EC2 reports KeyPairId {key_id!r}"

    by_primary = cc.get_resource(TypeName=KEY_TYPE, Identifier=key_name)["ResourceDescription"]
    by_secondary = cc.get_resource(
        TypeName=KEY_TYPE, Identifier=json.dumps({"KeyPairId": key_id})
    )["ResourceDescription"]
    assert by_secondary["Identifier"] == key_name, (
        f"GetResource by KeyPairId answered Identifier {by_secondary['Identifier']!r}, expected the "
        f"primary identifier {key_name!r}"
    )
    secondary_props = json.loads(by_secondary["Properties"])
    assert secondary_props == json.loads(by_primary["Properties"]), (
        f"the two identifier forms read different models: by KeyPairId {secondary_props!r}, by "
        f"KeyName {json.loads(by_primary['Properties'])!r}"
    )
    assert (secondary_props.get("KeyName"), secondary_props.get("KeyPairId")) == (key_name, key_id), (
        f"the model read by KeyPairId names KeyName {secondary_props.get('KeyName')!r} and "
        f"KeyPairId {secondary_props.get('KeyPairId')!r}, expected the key EC2 lists"
    )

    deleting = cc.delete_resource(
        TypeName=KEY_TYPE, Identifier=json.dumps({"KeyPairId": key_id})
    )["ProgressEvent"]
    assert (deleting["Operation"], deleting["Identifier"]) == ("DELETE", key_name), (
        f"DeleteResource by KeyPairId answered Operation {deleting['Operation']!r} and Identifier "
        f"{deleting['Identifier']!r}, expected DELETE on {key_name!r}"
    )
    deleted = _settled(cc, deleting["RequestToken"], budget)
    assert deleted["OperationStatus"] == "SUCCESS", (
        f"the delete by KeyPairId ended {deleted['OperationStatus']!r}: {deleted.get('StatusMessage')!r}"
    )

    code, message = _refused(lambda: ec2.describe_key_pairs(KeyNames=[key_name]))
    assert (code, message) == (
        "InvalidKeyPair.NotFound", f"The key pair '{key_name}' does not exist"
    ), f"EC2 answered {code!r} / {message!r} for the deleted key pair"

    code, message = _refused(lambda: cc.get_resource(TypeName=KEY_TYPE, Identifier=key_name))
    token = re.search(rf"RequestToken: ({UUID})\)$", message)
    assert token, f"the not-found message names no request token: {message!r}"
    assert (code, message) == (
        "ResourceNotFoundException",
        f"{KEY_TYPE} Handler returned status FAILED: NotFound "
        f"(HandlerErrorCode: NotFound, RequestToken: {token.group(1)})",
    ), f"GetResource of the deleted key pair answered {code!r} / {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
