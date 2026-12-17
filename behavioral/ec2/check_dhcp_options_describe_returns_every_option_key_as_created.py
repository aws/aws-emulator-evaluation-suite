"""dhcp-options-describe-returns-every-option-key-as-created."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dhcp-options-describe-returns-every-option-key-as-created"
GROUP = "dhcp-options"
SERVICES = ["ec2"]

# One value set per documented DHCP option key; four name servers is the documented maximum.
_OPTIONS = {
    "domain-name-servers": ["192.0.2.10", "192.0.2.11", "198.51.100.12", "203.0.113.13"],
    "domain-name": ["corp.example"],
    "ntp-servers": ["192.0.2.20", "198.51.100.21"],
    "netbios-name-servers": ["203.0.113.30", "203.0.113.31"],
    "netbios-node-type": ["2"],
    "ipv6-address-preferred-lease-time": ["86400"],
}


def _as_map(configs):
    """DhcpConfigurations as {key: sorted values}."""
    return {c["Key"]: sorted(v["Value"] for v in c.get("Values", [])) for c in configs}


def _delete_options(ec2, options_id):
    try:
        ec2.delete_dhcp_options(DhcpOptionsId=options_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDhcpOptionID.NotFound":
            raise


def _poll(read, done, *, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDhcpOptions returns every option key a create set, each with exactly its values,
    and the key and value filters find the set by any one stored value.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-behav-dhcp-")
    created = ec2.create_dhcp_options(
        DhcpConfigurations=[{"Key": k, "Values": v} for k, v in _OPTIONS.items()],
        TagSpecifications=[{"ResourceType": "dhcp-options",
                            "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}],
    )["DhcpOptions"]
    options_id = created["DhcpOptionsId"]
    ctx.on_cleanup(lambda oid=options_id: _delete_options(ec2, oid))
    assert re.fullmatch(r"dopt-[0-9a-f]{17}", options_id), f"DhcpOptionsId {options_id!r} is off its pattern"

    want = {k: sorted(v) for k, v in _OPTIONS.items()}
    created_map = _as_map(created["DhcpConfigurations"])
    assert created_map == want, f"create response held {created_map!r}, expected {want!r}"

    described = _poll(
        lambda: ec2.describe_dhcp_options(DhcpOptionsIds=[options_id])["DhcpOptions"],
        lambda sets: len(sets) == 1,
    )[0]
    described_map = _as_map(described["DhcpConfigurations"])
    for key, values in want.items():
        assert described_map.get(key) == values, (
            f"DescribeDhcpOptions returned {key}={described_map.get(key)!r}, expected {values!r}"
        )
    assert set(described_map) == set(want), (
        f"described keys {sorted(described_map)!r} differ from created keys {sorted(want)!r}"
    )
    assert described["OwnerId"] == ctx.account, f"OwnerId {described['OwnerId']!r} is not the caller"

    def _filtered(key, value):
        sets = ec2.describe_dhcp_options(Filters=[
            {"Name": "tag:Name", "Values": [name]},
            {"Name": "key", "Values": [key]},
            {"Name": "value", "Values": [value]},
        ])["DhcpOptions"]
        return [s["DhcpOptionsId"] for s in sets]

    for key, values in _OPTIONS.items():
        for value in values:
            found = _poll(lambda k=key, v=value: _filtered(k, v), lambda ids: options_id in ids)
            assert found == [options_id], f"key/value filter {key}={value} found {len(found)} set(s), expected 1"
    missing = _filtered("ntp-servers", "198.51.100.99")
    assert missing == [], f"a value the set never held matched {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
