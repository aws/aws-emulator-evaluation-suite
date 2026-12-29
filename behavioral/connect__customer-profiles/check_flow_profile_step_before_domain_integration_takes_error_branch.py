"""flow-profile-step-before-domain-integration-takes-error-branch."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-profile-step-before-domain-integration-takes-error-branch"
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
    """A flow that creates a profile keyed by the contact's account and records the branch."""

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
            "Identifier": "make-profile",
            "Type": "CreateCustomerProfile",
            "Parameters": {
                "ProfileRequestData": {
                    "City": "$.Attributes.place",
                    "AccountNumber": "$.Attributes.account",
                },
                "ProfileResponseData": ["City"],
            },
            "Transitions": {
                "NextAction": "on-success",
                "Errors": [{"NextAction": "on-error", "ErrorType": "NoMatchingError"}],
            },
        },
        mark("on-success", {"branch": "success", "made": "$.Customer.ProfileId",
                            "echoed": "$.Customer.City"}),
        mark("on-error", {"branch": "error"}),
        {"Identifier": "finish", "Type": "DisconnectParticipant", "Parameters": {},
         "Transitions": {}},
    ]
    return json.dumps({"Version": "2019-10-30", "StartAction": "make-profile",
                       "Actions": actions})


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


def _integrations_for(profiles, uri: str) -> list:
    """Every domain integration ListAccountIntegrations reports for ``uri``, all pages."""
    found, token = [], None
    while True:
        page = profiles.list_account_integrations(Uri=uri, **({"NextToken": token} if token else {}))
        found.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """A flow's Customer Profiles create step takes Error and creates nothing while no domain
    integrates the instance; once PutIntegration names the instance, the same flow takes
    Success and the profile id it records is the one the domain holds.
    """
    connect = ctx.client("connect")
    profiles = ctx.client("customer-profiles")

    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED",
        InstanceAlias=ctx.unique_name("sim2real-xsvc-cpi-"),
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

    status = _poll(
        lambda: connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"],
        lambda s: s != "CREATION_IN_PROGRESS",
        "a settled instance status",
        _wait_s(ctx, 120.0, 300.0),
        pause_s=5.0,
    )
    assert status == "ACTIVE", f"the instance settled in {status!r}, expected 'ACTIVE'"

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

    def start(place: str, account: str) -> str:
        cid = connect.start_task_contact(
            InstanceId=instance_id,
            ContactFlowId=flow_id,
            Name=ctx.unique_name("sim2real-task-"),
            Attributes={"place": place, "account": account},
        )["ContactId"]
        assert re.fullmatch(_UUID, cid), f"StartTaskContact ContactId has shape {cid!r}"
        return cid

    unlinked = _integrations_for(profiles, instance_arn)
    assert unlinked == [], f"before PutIntegration the instance already has {len(unlinked)} integration(s)"

    early_account = ctx.unique_name("acct-early-")
    early = _branch_of(ctx, connect, instance_id, start("Anytown", early_account))
    assert early.get("branch") == "error", (
        f"with no domain integrated the flow left {early!r}, expected branch 'error'"
    )
    assert "made" not in early, f"the Error branch recorded a profile id: {early!r}"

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
    linked = _integrations_for(profiles, instance_arn)
    assert [i["DomainName"] == domain for i in linked] == [True], (
        f"ListAccountIntegrations for the instance names {len(linked)} integration(s), "
        f"expected exactly the check's domain"
    )

    late_account = ctx.unique_name("acct-late-")
    late = _branch_of(ctx, connect, instance_id, start("Exampleville", late_account))
    assert late.get("branch") == "success", (
        f"with the domain integrated the flow left {late!r}, expected branch 'success'"
    )
    assert late.get("echoed") == "Exampleville", (
        f"the Success branch echoed City {late.get('echoed')!r}, expected 'Exampleville'"
    )
    made_id = late.get("made", "")
    assert re.fullmatch(_PROFILE_ID, made_id), f"the recorded profile id has shape {made_id!r}"

    found = _poll(
        lambda: _by_account(profiles, domain, late_account),
        lambda items: len(items) > 0,
        "the flow-created profile in SearchProfiles",
        _wait_s(ctx, 30.0, 240.0),
    )
    seen = [(p["ProfileId"] == made_id, (p.get("Address") or {}).get("City")) for p in found]
    assert seen == [(True, "Exampleville")], (
        f"SearchProfiles by account returned (matches recorded id, City) {seen!r}, "
        f"expected only the flow's profile with City 'Exampleville'"
    )
    stray = _by_account(profiles, domain, early_account)
    assert stray == [], f"the contact refused before integration left {len(stray)} profile(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
