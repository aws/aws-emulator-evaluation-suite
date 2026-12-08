"""update-network-rejects-an-ip-pool-cidr-with-a-33-bit-prefix."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-network-rejects-an-ip-pool-cidr-with-a-33-bit-prefix"
GROUP = "networks"
SERVICES = ["medialive"]


def _delete_network(ml, network_id, budget_s):
    """Delete the network, then poll until DescribeNetwork reads DELETED; not found is gone."""
    try:
        ml.delete_network(NetworkId=network_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    while ml.describe_network(NetworkId=network_id)["State"] != "DELETED":
        if time.monotonic() > deadline:
            raise AssertionError(f"network {network_id} not DELETED after {budget_s:.0f}s")
        time.sleep(2)


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateNetwork refuses an IP pool CIDR whose prefix length is 33 and leaves the network's
    pools as they were, while the same address with a /32 prefix is accepted.
    """
    ml = ctx.client("medialive")
    name = ctx.unique_name("sim2real-behav-mlnet-")
    budget = max(30.0, min(120.0, ctx.time_left() / 4))

    network_id = ml.create_network(
        Name=name, IpPools=[{"Cidr": "198.51.100.0/28"}], Tags={"sim2real": name}
    )["Id"]
    ctx.on_cleanup(lambda nid=network_id: _delete_network(ml, nid, budget))
    assert network_id.isdigit(), f"CreateNetwork returned id {network_id!r}, expected digits"

    code, message = _refused(
        lambda: ml.update_network(NetworkId=network_id, IpPools=[{"Cidr": "203.0.113.7/33"}])
    )
    assert code == "BadRequestException", f"a /33 pool was refused with {code!r}: {message!r}"
    head, tail = "The IP Pool CIDR ", " needs to be a valid IPv4 CIDR."
    assert message.startswith(head) and message.endswith(tail), (
        f"the refusal message {message!r} does not read 'The IP Pool CIDR <cidr> needs to be a "
        "valid IPv4 CIDR.'"
    )
    assert message[len(head):-len(tail)] == "203.0.113.7/33", (
        f"the refusal message {message!r} names another CIDR"
    )

    pools = [p["Cidr"] for p in ml.describe_network(NetworkId=network_id)["IpPools"]]
    assert pools == ["198.51.100.0/28"], f"after the refused update the pools read {pools!r}"

    ml.update_network(NetworkId=network_id, IpPools=[{"Cidr": "203.0.113.7/32"}])
    deadline = time.monotonic() + budget
    while True:
        pools = [p["Cidr"] for p in ml.describe_network(NetworkId=network_id)["IpPools"]]
        if pools == ["203.0.113.7/32"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert pools == ["203.0.113.7/32"], f"after the /32 update the pools read {pools!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
