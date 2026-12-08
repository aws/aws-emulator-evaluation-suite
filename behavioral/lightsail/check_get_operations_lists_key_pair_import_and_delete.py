"""get-operations-lists-key-pair-import-and-delete."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from behavioral_harness import tags

CHECK = "get-operations-lists-key-pair-import-and-delete"
GROUP = "operations"
SERVICES = ["lightsail"]

_FIELDS = ("id", "resourceName", "resourceType", "operationType", "status", "isTerminal")


def _openssh_public_key() -> str:
    """A fresh RSA public key in OpenSSH form; the private half is never kept."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    ).decode()


def _all_operations(ls):
    """Every operation GetOperations returns, following page tokens."""
    seen, token = [], None
    for _ in range(30):
        page = ls.get_operations(**({"pageToken": token} if token else {}))
        seen.extend(page["operations"])
        token = page.get("nextPageToken")
        if not token:
            return seen
    raise AssertionError(f"GetOperations still paging after 30 pages ({len(seen)} operations)")


def _terminal(ctx, ls, op_id):
    """GetOperation for ``op_id`` once it reports a terminal state."""
    stop = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 60.0))
    pause = 1.0
    while True:
        op = ls.get_operation(operationId=op_id)["operation"]
        if op["isTerminal"]:
            return op
        if time.monotonic() > stop:
            raise AssertionError(f"operation never turned terminal: {op!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _listed(ctx, ls, op_ids):
    """The GetOperations entries for ``op_ids``, polled until every one is present."""
    stop = time.monotonic() + max(30.0, min(300.0, ctx.time_left() - 60.0))
    while True:
        hits = {o["id"]: o for o in _all_operations(ls) if o["id"] in op_ids}
        if set(hits) == set(op_ids):
            return hits
        if time.monotonic() > stop:
            raise AssertionError(f"GetOperations lists {sorted(hits)!r} of the {len(op_ids)} expected ids")
        time.sleep(2.0)


def _forget_key(ls, name):
    try:
        ls.delete_key_pair(keyPairName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _view(op):
    return {k: op[k] for k in _FIELDS}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetOperations lists the operations an imported key pair's import and delete returned,
    each matching what GetOperation reports for its id once terminal.
    """
    ls = ctx.client("lightsail")
    name = ctx.unique_name("sim2real-behav-opkey-")

    ctx.on_cleanup(lambda n=name: _forget_key(ls, n))
    imported = ls.import_key_pair(keyPairName=name, publicKeyBase64=_openssh_public_key())["operation"]
    assert (imported["resourceName"], imported["resourceType"], imported["operationType"]) == (
        name, "KeyPair", "ImportKeyPair"
    ), f"import returned operation {_view(imported)!r}"

    removed = ls.delete_key_pair(keyPairName=name)["operation"]
    assert (removed["resourceName"], removed["resourceType"], removed["operationType"]) == (
        name, "KeyPair", "DeleteKeyPair"
    ), f"delete returned operation {_view(removed)!r}"
    assert removed["id"] != imported["id"], "import and delete returned the same operation id"

    final = {op_id: _terminal(ctx, ls, op_id) for op_id in (imported["id"], removed["id"])}
    for op in final.values():
        assert op["status"] == "Succeeded", f"operation ended {_view(op)!r}"

    listed = _listed(ctx, ls, set(final))
    for op_id, op in final.items():
        assert _view(listed[op_id]) == _view(op), (
            f"GetOperations shows {_view(listed[op_id])!r}, GetOperation shows {_view(op)!r}"
        )
        assert listed[op_id]["location"]["regionName"] == ctx.region, (
            f"operation listed in region {listed[op_id]['location']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
