"""deploy-lightsail-container-service-round-trip-disable-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-container-service-round-trip-disable-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails, not []."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks every 2 s until a status in ``terminal``; every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId after any create or update; unless DELETE_COMPLETE, raise each reason."""
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted needs no delete."""
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name>, its delete registered before the call."""
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, names=(), undo=None):
    """Assert ``fn()`` raises ``(code, message)``, each of ``names`` in the message read as <name>.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for name in sorted(names, key=len, reverse=True):
            text = text.replace(name, "<name>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# The templates and the check

def _service_body(service_name, label, disabled=False):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Svc": {"Type": "AWS::Lightsail::Container", "Properties": {
            "ServiceName": service_name,
            "Power": "nano",
            "Scale": 1,
            "IsDisabled": disabled,
            "Tags": [{"Key": "sim2real-svc-label", "Value": label}],
        }}},
        "Outputs": {
            "SvcRef": {"Value": {"Ref": "Svc"}},
            "SvcArn": {"Value": {"Fn::GetAtt": ["Svc", "ContainerArn"]}},
            "SvcUrl": {"Value": {"Fn::GetAtt": ["Svc", "Url"]}},
            "SvcPrincipal": {"Value": {"Fn::GetAtt": ["Svc", "PrincipalArn"]}},
        },
    })


def _labels(item):
    return {t["key"]: t.get("value", "") for t in item.get("tags", [])}


def _read_service(lightsail, service_name):
    return lightsail.get_container_services(serviceName=service_name)["containerServices"][0]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail container service reads back with its power, scale and tags.

    Disabling it in place keeps the same service and moves it to DISABLED; after the stack delete
    reads and updates of the service name answer not found.
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    stack = ctx.unique_name("sim2real-cfnls-ctr-")
    service_name = ctx.unique_name("sim2real-cfnls-svc-").lower()

    stack_id = create_stack(ctx, cf, stack, _service_body(service_name, "on"))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against the unfiltered GetContainerServices listing, then the read by name.
    every = until(lambda: [s["containerServiceName"] for s in
                           lightsail.get_container_services()["containerServices"]
                           if s["containerServiceName"] == service_name], bool)
    assert every == [out["SvcRef"]], f"GetContainerServices lists {every!r}; Ref {out['SvcRef']!r}"
    svc = until(lambda: _read_service(lightsail, service_name), lambda s: s["state"] == "READY",
                timeout_s=600.0)
    arn_prefix = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:ContainerService/"
    assert svc["arn"].startswith(arn_prefix) and svc["arn"] == out["SvcArn"], (
        f"GetAtt ContainerArn {out['SvcArn']!r}, service arn {svc['arn']!r}, prefix {arn_prefix!r}"
    )
    assert (out["SvcUrl"], out["SvcPrincipal"]) == (svc["url"], svc["principalArn"]), (
        f"GetAtt Url/PrincipalArn {(out['SvcUrl'], out['SvcPrincipal'])!r} vs service "
        f"{(svc['url'], svc['principalArn'])!r}"
    )
    shape = (svc["power"], svc["scale"], svc["isDisabled"], svc["resourceType"],
             svc["location"]["regionName"])
    assert shape == ("nano", 1, False, "ContainerService", ctx.region), f"service reads {shape!r}"
    want = {"sim2real": stack, "sim2real-svc-label": "on"}
    assert _labels(svc) == want, f"service tags {_labels(svc)!r}, expected {want!r}"

    # IsDisabled and a tag change in place: same ARN and creation time, state DISABLED.
    cf.update_stack(StackName=stack_id, TemplateBody=_service_body(service_name, "off", True))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"disable update ended {status!r}"
    want = {"sim2real": stack, "sim2real-svc-label": "off"}
    off = until(lambda: _read_service(lightsail, service_name),
                lambda s: s["state"] == "DISABLED" and _labels(s) == want, timeout_s=600.0)
    kept = (off["arn"], off["createdAt"], off["isDisabled"])
    assert kept == (svc["arn"], svc["createdAt"], True), (
        f"after disabling the service reads {kept!r}; it was {(svc['arn'], svc['createdAt'])!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: _read_service(lightsail, service_name), timeout_s=300.0)
    missing = ("NotFoundException", "The specified resource does not exist")
    expect_error(lambda: lightsail.get_container_services(serviceName=service_name), *missing)
    remaining = until(lambda: [s["containerServiceName"] for s in
                               lightsail.get_container_services()["containerServices"]
                               if s["containerServiceName"] == service_name], lambda r: r == [])
    assert remaining == [], f"GetContainerServices still lists the service: {remaining!r}"
    no_name = ("InvalidInputException", 'Resource with name "<name>" does not exist.')
    expect_error(lambda: lightsail.update_container_service(serviceName=service_name, scale=1),
                 *no_name, names=(service_name,))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
