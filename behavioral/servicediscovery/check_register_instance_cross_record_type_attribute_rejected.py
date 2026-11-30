"""register-instance-cross-record-type-attribute-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-instance-cross-record-type-attribute-rejected"
GROUP = "negative-classes"
SERVICES = ["servicediscovery"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterInstance is refused InvalidInput when Attributes carries only the A/AAAA
    attribute for a service whose DnsConfig declares a CNAME record; no instance is listed
    until a call supplying AWS_INSTANCE_CNAME succeeds."""
    sd = ctx.client("servicediscovery")
    domain = f"{ctx.unique_name('sim2real-cmns')}.com"

    create_op_id = sd.create_public_dns_namespace(Name=domain)["OperationId"]
    create_op = _wait_operation(sd, create_op_id)
    assert create_op["Status"] == "SUCCESS", (
        f"namespace create ended in {create_op['Status']}: {create_op.get('ErrorMessage')}"
    )
    ns_id = create_op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(sd, ns_id))

    svc = sd.create_service(
        Name=ctx.unique_name("sim2real-cmsvc-"),
        NamespaceId=ns_id,
        DnsConfig={"DnsRecords": [{"Type": "CNAME", "TTL": 30}], "RoutingPolicy": "WEIGHTED"},
    )["Service"]
    svc_id = svc["Id"]
    ctx.on_cleanup(lambda: _delete_service(sd, svc_id))

    wrong_type_id = ctx.unique_name("sim2real-wrong-")
    code, message = _refused(
        lambda: sd.register_instance(
            ServiceId=svc_id,
            InstanceId=wrong_type_id,
            Attributes={"AWS_INSTANCE_IPV4": "192.0.2.44"},
        )
    )
    assert code == "InvalidInput", f"expected InvalidInput, got {code}: {message!r}"
    assert message == "Required attribute(s) AWS_INSTANCE_CNAME are missing.", (
        f"unexpected InvalidInput message: {message!r}"
    )

    before = sd.list_instances(ServiceId=svc_id)["Instances"]
    assert before == [], (
        f"a refused RegisterInstance must register nothing, but ListInstances returned {before!r}"
    )

    target = f"{ctx.unique_name('sim2real-target')}.com"
    good_id = ctx.unique_name("sim2real-right-")
    register_op_id = sd.register_instance(
        ServiceId=svc_id, InstanceId=good_id, Attributes={"AWS_INSTANCE_CNAME": target}
    )["OperationId"]
    ctx.on_cleanup(lambda: _deregister(sd, svc_id, good_id))
    register_op = _wait_operation(sd, register_op_id)
    assert register_op["Status"] == "SUCCESS", (
        f"register ended in {register_op['Status']}: {register_op.get('ErrorMessage')}"
    )

    after = sd.list_instances(ServiceId=svc_id)["Instances"]
    after_ids = {inst["Id"] for inst in after}
    assert after_ids == {good_id}, (
        f"expected ListInstances to hold exactly {good_id!r} after the control, got {after_ids!r}"
    )
    listed = next(inst for inst in after if inst["Id"] == good_id)
    assert listed["Attributes"]["AWS_INSTANCE_CNAME"] == target, (
        f"expected AWS_INSTANCE_CNAME={target!r}, got {listed['Attributes']!r}"
    )


def _refused(fn):
    """Call fn(); return the (code, message) of the ClientError it raises.

    An unexpected success raises instead, since input real AWS rejects being accepted is the
    strongest fidelity signal available, and must never read as a passing code comparison.
    """
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_operation(sd, operation_id: str, timeout_s: float = 180.0, interval_s: float = 3.0):
    deadline = time.monotonic() + timeout_s
    op = None
    while time.monotonic() < deadline:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] in ("SUCCESS", "FAIL"):
            return op
        time.sleep(interval_s)
    raise AssertionError(
        f"operation {operation_id} did not reach a terminal state within {timeout_s}s "
        f"(last status={op['Status'] if op else None})"
    )


def _delete_namespace(sd, namespace_id: str) -> None:
    try:
        op_id = sd.delete_namespace(Id=namespace_id)["OperationId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NamespaceNotFound":
            return
        raise
    op = _wait_operation(sd, op_id)
    if op["Status"] == "FAIL":
        raise RuntimeError(
            f"DeleteNamespace {namespace_id} ended in FAIL: {op.get('ErrorCode')}: {op.get('ErrorMessage')}"
        )


def _delete_service(sd, service_id: str) -> None:
    try:
        sd.delete_service(Id=service_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ServiceNotFound":
            raise


def _deregister(sd, service_id: str, instance_id: str) -> None:
    try:
        op_id = sd.deregister_instance(ServiceId=service_id, InstanceId=instance_id)["OperationId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InstanceNotFound", "ServiceNotFound"):
            return
        raise
    op = _wait_operation(sd, op_id)
    if op["Status"] == "FAIL":
        raise RuntimeError(
            f"DeregisterInstance {instance_id} ended in FAIL: {op.get('ErrorCode')}: {op.get('ErrorMessage')}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
