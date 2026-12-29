"""flow-update-profile-value-over-255-characters-leaves-profile-unchanged."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-update-profile-value-over-255-characters-leaves-profile-unchanged"
GROUP = "cross-service"
SERVICES = ["connect", "customer-profiles"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_PROFILE_ID = r"[0-9a-f]{32}"
_GONE = "ResourceNotFoundException"
_LIMIT = 255
_MARKER = "written after the refused update"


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
    """A flow that finds the contact's profile by account, updates its City and records the branch."""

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
                "ProfileResponseData": ["BusinessName"],
            },
            "Transitions": {
                "NextAction": "change-city",
                "Errors": [
                    {"NextAction": "on-unfound", "ErrorType": "MultipleFoundError"},
                    {"NextAction": "on-unfound", "ErrorType": "NoneFoundError"},
                    {"NextAction": "on-unfound", "ErrorType": "NoMatchingError"},
                ],
            },
        },
        {
            "Identifier": "change-city",
            "Type": "UpdateCustomerProfile",
            "Parameters": {
                "ProfileRequestData": {"City": "$.Attributes.city"},
                "ProfileResponseData": ["City"],
            },
            "Transitions": {
                "NextAction": "on-success",
                "Errors": [{"NextAction": "on-error", "ErrorType": "NoMatchingError"}],
            },
        },
        mark("on-success", {"branch": "success", "city": "$.Customer.City"}),
        mark("on-error", {"branch": "error"}),
        mark("on-unfound", {"branch": "unfound"}),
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


def _city(profile: dict):
    return (profile.get("Address") or {}).get("City")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A flow's Customer Profiles update step given a 256-character City routes the contact down
    Error and the profile keeps its City, while the same step given 255 characters takes
    Success and the profile then reads back with that City and its BusinessName untouched.
    """
    connect = ctx.client("connect")
    profiles = ctx.client("customer-profiles")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-xsvc-cpu-"),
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

    account = ctx.unique_name("acct-upd-")
    profile_id = profiles.create_profile(
        DomainName=domain, AccountNumber=account, BusinessName="Example Corp", Address={"City": "Anytown"}
    )["ProfileId"]
    assert re.fullmatch(_PROFILE_ID, profile_id), f"CreateProfile ProfileId has shape {profile_id!r}"
    _poll(
        lambda: len(_by_account(profiles, domain, account)),
        lambda n: n == 1,
        "the new profile searchable by account",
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

    def route(city: str) -> dict:
        cid = connect.start_task_contact(
            InstanceId=instance_id,
            ContactFlowId=flow_id,
            Name=ctx.unique_name("sim2real-task-"),
            Attributes={"account": account, "city": city},
        )["ContactId"]
        assert re.fullmatch(_UUID, cid), f"StartTaskContact ContactId has shape {cid!r}"
        return _branch_of(ctx, connect, instance_id, cid)

    refused = route("W" * (_LIMIT + 1))
    assert refused.get("branch") == "error", (
        f"a {_LIMIT + 1}-character City left attributes {refused!r}, expected branch 'error'"
    )
    # A later write to the same profile, once searchable, shows a read no older than the refusal.
    profiles.update_profile(DomainName=domain, ProfileId=profile_id, AdditionalInformation=_MARKER)
    kept = _poll(
        lambda: _by_account(profiles, domain, account),
        lambda items: [p.get("AdditionalInformation") for p in items] == [_MARKER],
        "the later AdditionalInformation write in SearchProfiles",
        _wait_s(ctx, 30.0, 300.0),
    )
    assert [(p["ProfileId"] == profile_id, _city(p)) for p in kept] == [(True, "Anytown")], (
        f"after the refused update the profile reads (same id, City) "
        f"{[(p['ProfileId'] == profile_id, _city(p)) for p in kept]!r}, expected [(True, 'Anytown')]"
    )

    fits = "E" * _LIMIT
    accepted = route(fits)
    assert accepted.get("branch") == "success", (
        f"a {_LIMIT}-character City left attributes {accepted!r}, expected branch 'success'"
    )
    assert accepted.get("city") == fits, (
        f"the Success branch echoed a City of length {len(accepted.get('city', ''))}, expected {_LIMIT}"
    )
    after = _poll(
        lambda: _by_account(profiles, domain, account),
        lambda items: len(items) == 1 and _city(items[0]) == fits,
        "the updated City in SearchProfiles",
        _wait_s(ctx, 30.0, 240.0),
    )
    assert (after[0]["ProfileId"] == profile_id, after[0].get("BusinessName")) == (
        True, "Example Corp"
    ), (
        f"the updated profile reads (same id, BusinessName) "
        f"{(after[0]['ProfileId'] == profile_id, after[0].get('BusinessName'))!r}, "
        f"expected (True, 'Example Corp')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
