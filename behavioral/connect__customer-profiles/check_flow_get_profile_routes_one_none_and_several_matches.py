"""flow-get-profile-routes-one-none-and-several-matches."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-get-profile-routes-one-none-and-several-matches"
GROUP = "cross-service"
SERVICES = ["connect", "customer-profiles"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PROFILE_ID = r"[0-9a-f]{32}"
_GONE = "ResourceNotFoundException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_s(ctx, floor_s: float, reserve_s: float) -> float:
    """A wait bounded by the check's remaining time less ``reserve_s``, never below ``floor_s``."""
    left = ctx.time_left()
    return floor_s * 3 if left is None else max(floor_s, left - reserve_s)


def _poll(read, settled, label: str, budget_s: float, pause_s: float = 2.0):
    """Repeat ``read()`` until ``settled`` accepts its value; raise quoting the last one."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(pause_s)


def _remove_instance(ctx, connect, instance_id: str) -> None:
    """DeleteInstance, then read until DescribeInstance reports the instance not found."""
    try:
        connect.delete_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    deadline = time.monotonic() + _wait_s(ctx, 60.0, 5.0)
    while True:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("DescribeInstance still finds the deleted instance")
        time.sleep(2)


def _flow_content() -> str:
    """A flow that looks a profile up by the contact's account and records the branch taken."""

    def mark(ident: str, values: dict) -> dict:
        return {
            "Identifier": ident,
            "Type": "UpdateContactAttributes",
            "Parameters": {"Attributes": values, "TargetContact": "Current"},
            "Transitions": {
                "NextAction": "finish",
                "Errors": [{"NextAction": "finish", "ErrorType": "NoMatchingError"}],
            },
        }

    actions = [
        {
            "Identifier": "look-up",
            "Type": "GetCustomerProfile",
            "Parameters": {
                "ProfileRequestData": {
                    "IdentifierName": "_account",
                    "IdentifierValue": "$.Attributes.account",
                },
                "ProfileResponseData": ["BusinessName", "City"],
            },
            "Transitions": {
                "NextAction": "on-one",
                "Errors": [
                    {"NextAction": "on-several", "ErrorType": "MultipleFoundError"},
                    {"NextAction": "on-none", "ErrorType": "NoneFoundError"},
                    {"NextAction": "on-error", "ErrorType": "NoMatchingError"},
                ],
            },
        },
        mark("on-one", {"branch": "one", "found": "$.Customer.ProfileId",
                        "business": "$.Customer.BusinessName", "city": "$.Customer.City"}),
        mark("on-several", {"branch": "several"}),
        mark("on-none", {"branch": "none"}),
        mark("on-error", {"branch": "error"}),
        {"Identifier": "finish", "Type": "DisconnectParticipant", "Parameters": {},
         "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": "look-up", "Actions": actions})


def _branch_of(ctx, connect, instance_id: str, contact_id: str) -> dict:
    """The attributes the flow wrote once it recorded a branch for ``contact_id``."""
    return _poll(
        lambda: connect.get_contact_attributes(
            InstanceId=instance_id, InitialContactId=contact_id
        )["Attributes"],
        lambda attrs: "branch" in attrs,
        "a recorded flow branch",
        _wait_s(ctx, 60.0, 240.0),
    )


def _by_account(profiles, domain: str, account: str) -> list:
    return profiles.search_profiles(DomainName=domain, KeyName="_account", Values=[account])[
        "Items"
    ]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A flow's Customer Profiles get step finds a profile created through the API by its account
    number and hands its id, BusinessName and City to the contact; an account no profile holds
    takes the NoneFoundError branch and one two profiles share takes MultipleFoundError.
    """
    connect = ctx.client("connect")
    profiles = ctx.client("customer-profiles")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-xsvc-cpg-"),
        InboundCallsEnabled=True,
        OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id, instance_arn = made["Id"], made["Arn"]
    ctx.on_cleanup(lambda iid=instance_id: _remove_instance(ctx, connect, iid))
    assert re.fullmatch(_UUID, instance_id), f"CreateInstance Id has shape {instance_id!r}"

    domain = ctx.unique_name("amazon-connect-sim2real-xsvc-")
    profiles.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda d=domain: profiles.delete_domain(DomainName=d), _GONE))

    single = ctx.unique_name("acct-one-")
    shared = ctx.unique_name("acct-two-")
    absent = ctx.unique_name("acct-none-")
    single_id = profiles.create_profile(
        DomainName=domain, AccountNumber=single, BusinessName="AnyCompany", Address={"City": "Anytown"}
    )["ProfileId"]
    assert re.fullmatch(_PROFILE_ID, single_id), f"CreateProfile ProfileId has shape {single_id!r}"
    for city in ("Anytown", "Exampleville"):
        profiles.create_profile(DomainName=domain, AccountNumber=shared, Address={"City": city})
    _poll(
        lambda: (len(_by_account(profiles, domain, single)), len(_by_account(profiles, domain, shared))),
        lambda counts: counts == (1, 2),
        "both accounts searchable with 1 and 2 profiles",
        _wait_s(ctx, 30.0, 300.0),
    )

    status = _poll(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "a settled instance status",
        _wait_s(ctx, 120.0, 300.0),
        pause_s=5.0,
    )
    assert status == "ACTIVE", f"the instance settled in {status!r}, expected 'ACTIVE'"

    profiles.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName="CTR",
        TemplateId="CTR-NoInferred",
        Description="contact records of the check's own instance",
    )
    ctx.on_cleanup(
        _teardown(
            lambda d=domain: profiles.delete_profile_object_type(DomainName=d,
                                                                 ObjectTypeName="CTR"),
            _GONE,
        )
    )
    profiles.put_integration(DomainName=domain, Uri=instance_arn, ObjectTypeName="CTR")
    ctx.on_cleanup(
        _teardown(
            lambda d=domain, u=instance_arn: profiles.delete_integration(DomainName=d, Uri=u),
            _GONE,
        )
    )

    flow_id = connect.create_contact_flow(
        InstanceId=instance_id,
        Name=ctx.unique_name("sim2real-xsvc-flow-"),
        Type="CONTACT_FLOW",
        Content=_flow_content(),
        Tags={"sim2real": CHECK},
    )["ContactFlowId"]
    ctx.on_cleanup(
        _teardown(
            lambda f=flow_id: connect.delete_contact_flow(InstanceId=instance_id,
                                                          ContactFlowId=f),
            _GONE,
        )
    )
    assert re.fullmatch(_UUID, flow_id), f"ContactFlowId has shape {flow_id!r}"

    def route(account: str) -> dict:
        cid = connect.start_task_contact(
            InstanceId=instance_id,
            ContactFlowId=flow_id,
            Name=ctx.unique_name("sim2real-task-"),
            Attributes={"account": account},
        )["ContactId"]
        assert re.fullmatch(_UUID, cid), f"StartTaskContact ContactId has shape {cid!r}"
        return _branch_of(ctx, connect, instance_id, cid)

    one = route(single)
    assert one.get("branch") == "one", f"a one-profile account left {one!r}, expected branch 'one'"
    assert one.get("found") == single_id, (
        f"the flow recorded profile id {one.get('found')!r}, "
        f"expected the id CreateProfile returned, {single_id!r}"
    )
    assert (one.get("business"), one.get("city")) == ("AnyCompany", "Anytown"), (
        f"the flow read BusinessName/City {(one.get('business'), one.get('city'))!r}, "
        f"expected ('AnyCompany', 'Anytown')"
    )

    none = route(absent)
    assert none.get("branch") == "none", f"an unheld account left {none!r}, expected branch 'none'"
    assert "found" not in none, f"the NoneFoundError branch recorded a profile: {none!r}"

    several = route(shared)
    assert several.get("branch") == "several", (
        f"a two-profile account left {several!r}, expected branch 'several'"
    )
    assert "found" not in several, f"the MultipleFoundError branch recorded a profile: {several!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
