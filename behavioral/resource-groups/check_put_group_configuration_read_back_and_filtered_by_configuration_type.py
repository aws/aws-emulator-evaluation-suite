"""put-group-configuration-read-back-and-filtered-by-configuration-type."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-group-configuration-read-back-and-filtered-by-configuration-type"
GROUP = "configuration"
SERVICES = ["resource-groups"]

_HOSTS = "AWS::EC2::HostManagement"
_POOL = "AWS::EC2::CapacityReservationPool"


def _host_config(params):
    """A host-management configuration with the Generic item that type requires."""
    return [
        {"Type": _HOSTS, "Parameters": params},
        {
            "Type": "AWS::ResourceGroups::Generic",
            "Parameters": [
                {"Name": "allowed-resource-types", "Values": ["AWS::EC2::Host"]},
                {"Name": "deletion-protection", "Values": ["UNLESS_EMPTY"]},
            ],
        },
    ]


_BEFORE = _host_config([
    {"Name": "auto-release-host", "Values": ["false"]},
    {"Name": "any-host-based-license-configuration", "Values": ["true"]},
])
_AFTER = _host_config([
    {"Name": "auto-release-host", "Values": ["true"]},
    {"Name": "allowed-host-families", "Values": ["c5", "m5"]},
    {"Name": "any-host-based-license-configuration", "Values": ["true"]},
])
_POOL_CONFIG = [
    {"Type": _POOL},
    {
        "Type": "AWS::ResourceGroups::Generic",
        "Parameters": [{"Name": "allowed-resource-types", "Values": ["AWS::EC2::CapacityReservation"]}],
    },
]

def _gone_ok(undo):
    """Cleanup that runs ``undo()``; only the group's own NotFoundException counts as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return _run


def _settled(rg, group):
    """GetGroupConfiguration's GroupConfiguration once Status leaves UPDATING (60 s bound)."""
    deadline = time.monotonic() + 60
    while True:
        conf = rg.get_group_configuration(Group=group).get("GroupConfiguration", {})
        if conf.get("Status") != "UPDATING":
            return conf
        if time.monotonic() > deadline:
            raise AssertionError(f"group configuration still UPDATING after 60 s: {conf!r}")
        time.sleep(2)


def _typed_groups(rg, ctype):
    """ARNs ListGroups returns, across every page, for the ``ctype`` configuration-type filter."""
    arns, kw = set(), {}
    for _ in range(50):
        page = rg.list_groups(
            Filters=[{"Name": "configuration-type", "Values": [ctype]}], MaxResults=50, **kw
        )
        arns |= {g["GroupArn"] for g in page["GroupIdentifiers"]}
        if not page.get("NextToken"):
            return arns
        kw = {"NextToken": page["NextToken"]}
    raise AssertionError("ListGroups still returned a NextToken after 50 pages")


def _until(pred, what):
    """Poll ``pred()`` until truthy within 60 s; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + 60
    while not pred():
        if time.monotonic() > deadline:
            raise AssertionError(f"after 60 s: {what}")
        time.sleep(2)


def _same_items(conf, want, ident):
    """Assert a settled configuration holds exactly the ``want`` items; parameter order is not graded."""
    assert conf.get("Status") == "UPDATE_COMPLETE", f"{ident}: configuration settled as {conf!r}"
    got = conf.get("Configuration", [])

    def keyed(items):
        return {i["Type"]: {p["Name"]: p["Values"] for p in i.get("Parameters", [])} for i in items}

    by_type, sent = keyed(got), keyed(want)
    assert len(got) == len(want) and by_type == sent, (
        f"{ident}: GetGroupConfiguration returned {got!r}, expected {want!r}"
    )
    assert not conf.get("ProposedConfiguration"), f"{ident}: a settled update still proposes {conf!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutGroupConfiguration addressed by group ARN replaces the configuration the create set: by
    name and ARN GetGroupConfiguration returns the new parameters, and the configuration-type
    filter lists each group under its own type only.

    Reference: https://docs.aws.amazon.com/ARG/latest/APIReference/API_PutGroupConfiguration.html
    """
    rg = ctx.client("resource-groups")

    def make(prefix, config):
        name = ctx.unique_name(prefix)
        arn = rg.create_group(Name=name, Configuration=config, Tags={"sim2real": name})["Group"]["GroupArn"]
        ctx.on_cleanup(_gone_ok(lambda: rg.delete_group(Group=name)))
        want = rf"arn:aws[-a-z]*:resource-groups:{re.escape(ctx.region)}:{ctx.account}:group/{re.escape(name)}"
        assert re.fullmatch(want, arn), f"CreateGroup minted GroupArn of unexpected shape {arn!r}"
        _same_items(_settled(rg, name), config, name)
        return name, arn

    name, arn = make("sim2real-rgconf-", _BEFORE)
    pool, pool_arn = make("sim2real-rgconfpool-", _POOL_CONFIG)

    rg.put_group_configuration(Group=arn, Configuration=_AFTER)
    for ident in (name, arn):
        _same_items(_settled(rg, ident), _AFTER, ident)
    _same_items(_settled(rg, pool), _POOL_CONFIG, pool)

    _until(lambda: arn in _typed_groups(rg, _HOSTS), "the reconfigured group is not listed as host-managed")
    _until(lambda: pool_arn in _typed_groups(rg, _POOL), "the pool group is not listed as a pool group")
    assert pool_arn not in _typed_groups(rg, _HOSTS), "the pool group is listed under the host-management filter"
    assert arn not in _typed_groups(rg, _POOL), "the host-managed group is listed under the pool filter"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
