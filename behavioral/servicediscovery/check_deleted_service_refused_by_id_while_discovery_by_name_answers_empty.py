"""deleted-service-refused-by-id-while-discovery-by-name-answers-empty."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-service-refused-by-id-while-discovery-by-name-answers-empty"
GROUP = "discover-instances"
SERVICES = ["servicediscovery"]

_TAG = [{"Key": "sim2real", "Value": "sd-deleted-discovery"}]


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _guarded(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    return time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))


def _finish(ctx, sd, operation_id):
    """Poll an asynchronous Cloud Map operation to SUCCESS; FAIL or the deadline raises."""
    stop = _deadline(ctx, 120.0)
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] == "SUCCESS":
            return op
        if op["Status"] == "FAIL":
            raise AssertionError(f"operation ended FAIL with {op.get('ErrorCode')!r}")
        if time.monotonic() > stop:
            raise AssertionError(f"operation still {op['Status']} at its deadline")
        time.sleep(2)


def _discover_until(ctx, sd, ns_name, svc_name, settled, what):
    """DiscoverInstances read until ``settled(answer)``; the last answer is quoted on timeout."""
    stop = _deadline(ctx, 60.0)
    while True:
        answer = sd.discover_instances(NamespaceName=ns_name, ServiceName=svc_name)
        if settled(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(
                f"{what} never held; last answer: instances "
                f"{[i.get('InstanceId') for i in answer['Instances']]!r}, "
                f"revision {answer.get('InstancesRevision')!r}"
            )
        time.sleep(2)


def _get_until_refused(ctx, sd, svc_id):
    """GetService read until the deletion lands and the read is refused; still served at the deadline returns."""
    stop = _deadline(ctx, 60.0)
    while True:
        served = sd.get_service(Id=svc_id)
        if time.monotonic() > stop:
            return served
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A live service GetService serves is refused by id with ServiceNotFound once deleted, while
    DiscoverInstances for its name answers 200, no instances and revision 0, not ServiceNotFound,
    where the live service answered its instance at a nonzero revision."""
    sd = ctx.client("servicediscovery")

    ns_name = ctx.unique_name("sim2real-sd-gonesvc-ns-")
    ns_op = sd.create_http_namespace(Name=ns_name, Tags=_TAG)["OperationId"]

    def _drop_namespace():
        created = sd.get_operation(OperationId=ns_op)["Operation"]
        if created["Status"] in ("SUBMITTED", "PENDING"):
            created = _finish(ctx, sd, ns_op)
        if created["Status"] != "SUCCESS":
            return
        try:
            op_id = sd.delete_namespace(Id=created["Targets"]["NAMESPACE"])["OperationId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            raise
        _finish(ctx, sd, op_id)

    ctx.on_cleanup(_drop_namespace)
    ns_id = _finish(ctx, sd, ns_op)["Targets"]["NAMESPACE"]
    assert re.fullmatch(r"ns-[a-z0-9]{16}", ns_id), f"the namespace operation targeted id {ns_id!r}"

    svc_name = ctx.unique_name("sim2real-sd-gonesvc-svc-")
    svc_id = sd.create_service(Name=svc_name, NamespaceId=ns_id, Tags=_TAG)["Service"]["Id"]
    ctx.on_cleanup(_guarded(lambda: sd.delete_service(Id=svc_id), "ServiceNotFound"))
    assert re.fullmatch(r"srv-[a-z0-9]{16}", svc_id), f"CreateService answered service id {svc_id!r}"

    inst_id = ctx.unique_name("sim2real-sd-gonesvc-inst-")
    reg_op = sd.register_instance(ServiceId=svc_id, InstanceId=inst_id, Attributes={"tier": "blue"})
    ctx.on_cleanup(_guarded(
        lambda: _finish(ctx, sd, sd.deregister_instance(ServiceId=svc_id, InstanceId=inst_id)["OperationId"]),
        "InstanceNotFound", "ServiceNotFound",
    ))
    _finish(ctx, sd, reg_op["OperationId"])

    served = sd.get_service(Id=svc_id)["Service"]
    assert (served["Id"], served["Name"], served["NamespaceId"]) == (svc_id, svc_name, ns_id), (
        f"GetService on the live service answered id {served.get('Id')!r}, name {served.get('Name')!r}, "
        f"namespace {served.get('NamespaceId')!r}"
    )

    live = _discover_until(
        ctx, sd, ns_name, svc_name,
        lambda a: [i["InstanceId"] for i in a["Instances"]] == [inst_id],
        "discovery of the one registered instance",
    )
    assert live["Instances"][0]["Attributes"] == {"tier": "blue"}, (
        f"the live instance carried attributes {live['Instances'][0]['Attributes']!r}, expected tier=blue"
    )
    assert live["InstancesRevision"] > 0, (
        f"a service holding a registered instance answered revision {live['InstancesRevision']!r}"
    )

    dereg_op = sd.deregister_instance(ServiceId=svc_id, InstanceId=inst_id)["OperationId"]
    _finish(ctx, sd, dereg_op)
    _discover_until(
        ctx, sd, ns_name, svc_name, lambda a: a["Instances"] == [],
        "an empty discovery after the only instance was deregistered",
    )

    sd.delete_service(Id=svc_id)

    by_id = _refusal(lambda: _get_until_refused(ctx, sd, svc_id))
    assert by_id == ("ServiceNotFound", ""), (
        f"GetService on the deleted service answered {by_id!r}, expected ServiceNotFound with an empty message"
    )

    _discover_until(
        ctx, sd, ns_name, svc_name,
        lambda a: a["Instances"] == [] and a["InstancesRevision"] == 0,
        "an empty discovery at revision 0 for the deleted service's name",
    )
    revision = sd.discover_instances_revision(NamespaceName=ns_name, ServiceName=svc_name)
    assert revision["InstancesRevision"] == 0, (
        f"DiscoverInstancesRevision for the deleted service's name answered "
        f"{revision['InstancesRevision']!r}, expected 0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
