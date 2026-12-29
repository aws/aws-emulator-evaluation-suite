"""flow-profile-create-for-unprefixed-domain-rejected-until-relinked."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "flow-profile-create-for-unprefixed-domain-rejected-until-relinked"
GROUP = "flow-integration"
SERVICES = ["connect", "customer-profiles"]

_GONE = ("ResourceNotFoundException",)
_HEX32 = r"[0-9a-f]{32}"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_CALLER = "caller@example.com"


def _teardown(undo, *not_found):
    """A cleanup that treats only ``not_found`` codes as already gone and raises on the rest."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refusal(fn):
    """The ClientError ``fn`` raises; an accepted request fails the check with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f"the request was accepted, expected a refusal: {got!r}")


def _settle_instance(connect, iid, budget_s):
    """Read the instance until it is no longer being created; return the status it settled in."""
    stop = time.monotonic() + budget_s
    while True:
        state = connect.describe_instance(InstanceId=iid)["Instance"]["InstanceStatus"]
        if state != "CREATION_IN_PROGRESS":
            return state
        if time.monotonic() > stop:
            raise AssertionError(f"instance still CREATION_IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _drop_instance(connect, iid, budget_s=300.0):
    """DeleteInstance, then read until DescribeInstance no longer finds it."""
    connect.delete_instance(InstanceId=iid)
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            connect.describe_instance(InstanceId=iid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in _GONE:
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance still readable {budget_s:.0f}s after DeleteInstance")


def _purge_flow_logs(logs, group, budget_s=120.0):
    """Delete the instance's flow log group until three consecutive reads find it absent."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in _GONE:
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"flow log group {group} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _task_attributes(connect, iid, cid, budget_s=90.0):
    """Contact attributes of ``cid`` once the flow has written its ``outcome`` attribute."""
    stop = time.monotonic() + budget_s
    while True:
        got = connect.get_contact_attributes(InstanceId=iid, InitialContactId=cid)["Attributes"]
        if "outcome" in got:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"flow wrote no outcome within {budget_s:.0f}s; attributes {got!r}")
        time.sleep(2)


def _record(ident, values):
    """An UpdateContactAttributes action that ends the flow."""
    return {
        "Identifier": ident,
        "Type": "UpdateContactAttributes",
        "Parameters": {"Attributes": values, "TargetContact": "Current"},
        "Transitions": {"NextAction": "finish", "Errors": [{"NextAction": "finish", "ErrorType": "NoMatchingError"}]},
    }


_CREATE_FLOW = json.dumps({
    "Version": "2019-10-30",
    "StartAction": "enrol",
    "Actions": [
        {
            "Identifier": "enrol",
            "Type": "CreateCustomerProfile",
            "Parameters": {
                "ProfileRequestData": {"EmailAddress": _CALLER, "FirstName": "Mary"},
                "ProfileResponseData": ["FirstName"],
            },
            "Transitions": {"NextAction": "created", "Errors": [{"NextAction": "failed", "ErrorType": "NoMatchingError"}]},
        },
        _record("created", {"outcome": "created", "profile": "$.Customer.ProfileId", "first": "$.Customer.FirstName"}),
        _record("failed", {"outcome": "error"}),
        {"Identifier": "finish", "Type": "DisconnectParticipant", "Parameters": {}, "Transitions": {}},
    ],
})


def _search(profiles, domain):
    """Profiles in ``domain`` keyed by the caller's email, all pages."""
    found, token = [], None
    while True:
        page = profiles.search_profiles(
            DomainName=domain, KeyName="_email", Values=[_CALLER], **({"NextToken": token} if token else {})
        )
        found.extend(page["Items"])
        token = page.get("NextToken")
        if not token:
            return found


def _run_task(ctx, connect, iid, flow_id, name):
    """Start a task through the flow and return its attributes once the flow recorded an outcome."""
    cid = connect.start_task_contact(InstanceId=iid, ContactFlowId=flow_id, Name=name)["ContactId"]
    ctx.on_cleanup(_teardown(lambda c=cid: connect.stop_contact(InstanceId=iid, ContactId=c),
                             "ContactNotFoundException", *_GONE))
    assert re.fullmatch(_UUID, cid), f"StartTaskContact ContactId {cid!r} is not a UUID"
    return _task_attributes(connect, iid, cid)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A flow's CreateCustomerProfile block takes its error branch while the instance is linked to a domain
    not named amazon-connect-*, writing no profile; relinked to such a domain, it creates a searchable one.
    """
    connect = ctx.client("connect")
    profiles = ctx.client("customer-profiles")
    logs = ctx.client("logs")
    label = {"sim2real": CHECK}
    alias = ctx.unique_name("sim2real-xsvc-cpc-").lower()[:40]

    ctx.on_cleanup(lambda: _purge_flow_logs(logs, f"/aws/connect/{alias}"))
    made = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=alias,
        InboundCallsEnabled=True, OutboundCallsEnabled=False, Tags=label,
    )
    iid = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_instance(connect, iid), *_GONE))
    assert re.fullmatch(_UUID, iid), f"CreateInstance Id {iid!r} is not a UUID"
    instance_arn = made["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:connect:{re.escape(ctx.region)}:{ctx.account}:instance/{iid}", instance_arn
    ), f"CreateInstance Arn {instance_arn!r} is not this instance's ARN"
    settled = _settle_instance(connect, iid, 600.0)
    assert settled == "ACTIVE", f"instance settled in {settled!r}, expected 'ACTIVE'"

    plain = ctx.unique_name("sim2real-xsvc-cpc-")
    profiles.create_domain(DomainName=plain, DefaultExpirationDays=1, Tags=label)
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=plain), *_GONE))
    prefixed = ctx.unique_name("amazon-connect-sim2real-cpc-")
    profiles.create_domain(DomainName=prefixed, DefaultExpirationDays=1, Tags=label)
    ctx.on_cleanup(_teardown(lambda: profiles.delete_domain(DomainName=prefixed), *_GONE))

    profiles.put_integration(DomainName=plain, Uri=instance_arn, ObjectTypeName="CTR")
    ctx.on_cleanup(_teardown(lambda: profiles.delete_integration(DomainName=plain, Uri=instance_arn), *_GONE))
    flow_id = connect.create_contact_flow(
        InstanceId=iid, Name="sim2real-enrol-caller", Type="CONTACT_FLOW", Content=_CREATE_FLOW, Tags=label,
    )["ContactFlowId"]
    ctx.on_cleanup(_teardown(lambda: connect.delete_contact_flow(InstanceId=iid, ContactFlowId=flow_id), *_GONE))
    assert re.fullmatch(_UUID, flow_id), f"ContactFlowId {flow_id!r} is not a UUID"

    first = _run_task(ctx, connect, iid, flow_id, "sim2real enrol unprefixed")
    assert first == {"outcome": "error"}, f"linked to {plain!r} the flow recorded {first!r}, expected the error branch"
    stray = _search(profiles, plain)
    assert stray == [], f"the unprefixed domain holds {len(stray)} profile(s) for the caller after the error branch"

    profiles.delete_integration(DomainName=plain, Uri=instance_arn)
    profiles.put_integration(DomainName=prefixed, Uri=instance_arn, ObjectTypeName="CTR")
    ctx.on_cleanup(_teardown(lambda: profiles.delete_integration(DomainName=prefixed, Uri=instance_arn), *_GONE))
    linked = {i["DomainName"] for i in profiles.list_account_integrations(Uri=instance_arn)["Items"]}
    assert linked == {prefixed}, f"ListAccountIntegrations names domains {sorted(linked)!r}, expected only the prefixed one"

    # The relink may take a moment to reach the flow runtime: retry the task a bounded number of times.
    second = {}
    for attempt in range(6):
        second = _run_task(ctx, connect, iid, flow_id, f"sim2real enrol prefixed {attempt}")
        if second.get("outcome") == "created":
            break
        time.sleep(2)
    assert second.get("outcome") == "created", f"after the relink the flow still recorded {second!r}"
    made_id = second.get("profile", "")
    assert re.fullmatch(_HEX32, made_id), f"the flow's $.Customer.ProfileId {made_id!r} is not 32 hex characters"
    assert second == {"outcome": "created", "profile": made_id, "first": "Mary"}, (
        f"the created branch recorded {second!r}"
    )

    stop = time.monotonic() + 60.0
    found = _search(profiles, prefixed)
    while not found and time.monotonic() < stop:
        time.sleep(2)
        found = _search(profiles, prefixed)
    seen = [(p["ProfileId"], p.get("FirstName"), p.get("EmailAddress")) for p in found]
    assert seen == [(made_id, "Mary", _CALLER)], f"SearchProfiles in the prefixed domain returned {seen!r}"
    still = _search(profiles, plain)
    assert still == [], f"the unprefixed domain gained {len(still)} profile(s) for the caller"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
