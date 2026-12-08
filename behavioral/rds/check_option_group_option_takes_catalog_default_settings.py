"""option-group-option-takes-catalog-default-settings."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "option-group-option-takes-catalog-default-settings"
GROUP = "option-groups"
SERVICES = ["rds"]

_ENGINE = "mysql"
_MAJOR = "8.0"
_OPTION = "MARIADB_AUDIT_PLUGIN"
_SET = "SERVER_AUDIT_QUERY_LOG_LIMIT"
_SET_VALUE = "2048"


def _catalog_option(rds) -> dict:
    """The DescribeOptionGroupOptions entry for the audit option of the engine version."""
    pages = rds.get_paginator("describe_option_group_options").paginate(
        EngineName=_ENGINE, MajorEngineVersion=_MAJOR
    )
    found = [o for p in pages for o in p["OptionGroupOptions"] if o["Name"] == _OPTION]
    assert len(found) == 1, f"{_ENGINE} {_MAJOR} lists {len(found)} {_OPTION} entries, expected 1"
    return found[0]


def _options(rds, name) -> list:
    groups = rds.describe_option_groups(OptionGroupName=name)["OptionGroupsList"]
    assert [g["OptionGroupName"] for g in groups] == [name], (
        f"DescribeOptionGroups by name returned {len(groups)} group(s)"
    )
    return groups[0]["Options"]


def _drop(rds, name) -> None:
    try:
        rds.delete_option_group(OptionGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "OptionGroupNotFoundFault":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An option added with one explicit setting carries that value, and every other setting with a
    catalog default carries the DefaultValue DescribeOptionGroupOptions lists for it.
    """
    rds = ctx.client("rds")
    entry = _catalog_option(rds)
    shape = (entry.get("EngineName"), entry.get("MajorEngineVersion"), entry.get("PortRequired"),
             entry.get("Permanent"), entry.get("Persistent"), entry.get("OptionsDependedOn"))
    assert shape == (_ENGINE, _MAJOR, False, False, False, []), (
        f"{_OPTION} catalog entry reads (engine, version, port, permanent, persistent, needs) "
        f"{shape!r}"
    )
    catalog = {s["SettingName"]: s for s in entry["OptionGroupOptionSettings"]}
    assert _SET in catalog and catalog[_SET].get("IsModifiable") is True, (
        f"{_SET} in the catalog is {catalog.get(_SET)!r}, expected a modifiable setting"
    )
    defaults = {n: s["DefaultValue"] for n, s in catalog.items() if "DefaultValue" in s}
    assert _SET in defaults and defaults[_SET] != _SET_VALUE, (
        f"{_SET} catalog default is {defaults.get(_SET)!r}, expected one other than {_SET_VALUE!r}"
    )
    assert len(defaults) >= 2, f"the catalog lists defaults only for {sorted(defaults)!r}"

    name = ctx.unique_name("sim2real-rds-og-defaults-")
    created = rds.create_option_group(
        OptionGroupName=name, EngineName=_ENGINE, MajorEngineVersion=_MAJOR,
        OptionGroupDescription="option settings default from the catalog",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["OptionGroup"]
    ctx.on_cleanup(lambda: _drop(rds, name))
    echo = (created["OptionGroupName"], created["EngineName"], created["MajorEngineVersion"],
            created["Options"])
    assert echo == (name, _ENGINE, _MAJOR, []), f"CreateOptionGroup echoed {echo!r}"

    added = rds.modify_option_group(
        OptionGroupName=name, ApplyImmediately=True,
        OptionsToInclude=[{"OptionName": _OPTION,
                           "OptionSettings": [{"Name": _SET, "Value": _SET_VALUE}]}],
    )["OptionGroup"]
    assert [o["OptionName"] for o in added["Options"]] == [_OPTION], (
        f"ModifyOptionGroup answered options {[o['OptionName'] for o in added['Options']]!r}"
    )

    options = _options(rds, name)
    assert [o["OptionName"] for o in options] == [_OPTION], (
        f"the group lists options {[o['OptionName'] for o in options]!r}, expected [{_OPTION!r}]"
    )
    option = options[0]
    assert (option.get("Permanent"), option.get("Persistent"), option.get("Port")) == (
        False, False, None,
    ), f"the added option reads permanent/persistent/port {option!r}"
    settings = {s["Name"]: s.get("Value") for s in option["OptionSettings"]}
    assert settings.get(_SET) == _SET_VALUE, (
        f"{_SET} in the group is {settings.get(_SET)!r}, expected the explicit {_SET_VALUE!r}"
    )
    for setting, default in defaults.items():
        if setting == _SET:
            continue
        assert settings.get(setting) == default, (
            f"{setting} in the group is {settings.get(setting)!r}, expected the catalog "
            f"default {default!r}"
        )

    rds.modify_option_group(OptionGroupName=name, ApplyImmediately=True, OptionsToRemove=[_OPTION])
    left = _options(rds, name)
    assert left == [], f"after removing {_OPTION} the group lists {[o['OptionName'] for o in left]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
