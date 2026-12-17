"""deploy-iot-certificates-from-csr-paged-through-list-certificates-marker."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "deploy-iot-certificates-from-csr-paged-through-list-certificates-marker"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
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
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_LOGICAL = ("CertA", "CertB", "CertC")
_PAGE = 2
_WALK_BUDGET_S = 60.0


def _csr(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    request = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(
        key, hashes.SHA256()
    )
    return request.public_bytes(serialization.Encoding.PEM).decode()


def _template(csrs):
    resources, outputs = {}, {}
    for logical, csr in zip(_LOGICAL, csrs):
        resources[logical] = {"Type": "AWS::IoT::Certificate", "Properties": {
            "CertificateSigningRequest": csr, "Status": "ACTIVE",
        }}
        outputs[f"{logical}Id"] = {"Value": {"Ref": logical}}
        outputs[f"{logical}Arn"] = {"Value": {"Fn::GetAtt": [logical, "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _walk(iot):
    """Every ListCertificates page in ascending creation order, following nextMarker to its end."""
    pages, marker = [], None
    deadline = time.monotonic() + _WALK_BUDGET_S
    while True:
        kw = {"pageSize": _PAGE, "ascendingOrder": True}
        if marker is not None:
            kw["marker"] = marker
        resp = iot.list_certificates(**kw)
        pages.append(resp["certificates"])
        marker = resp.get("nextMarker")
        if not marker:
            return pages
        assert time.monotonic() < deadline, (
            f"nextMarker still present after {len(pages)} pages in {_WALK_BUDGET_S:.0f}s"
        )


def _ids(pages):
    return [c["certificateId"] for page in pages for c in page]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Certificates a stack signs from CSRs are each listed once across ListCertificates pages.

    Every page holds at most pageSize entries, nextMarker leads on until it is absent, ascending
    order follows creationDate, and the stack's delete removes them from the walk.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-xsvc-iotlc-")

    stack_id = create_stack(ctx, cf, stack, _template([_csr(f"{stack}-{n}") for n in _LOGICAL]))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    own = {out[f"{n}Id"]: out[f"{n}Arn"] for n in _LOGICAL}
    for cid, arn in own.items():
        assert re.fullmatch(r"[0-9a-f]{64}", cid), f"certificate id of length {len(cid)} not hex64"
        want_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/{cid}"
        assert arn == want_arn, "certificate ARN is not arn:aws:iot:<region>:<account>:cert/<id>"
    assert len(own) == len(_LOGICAL), f"stack certificates share an id: {sorted(own)!r}"

    pages = until(lambda: _walk(iot), lambda p: set(own) <= set(_ids(p)))
    sizes = [len(page) for page in pages]
    assert all(size <= _PAGE for size in sizes), f"page sizes {sizes!r} exceed {_PAGE}"
    ids = _ids(pages)
    assert len(ids) == len(set(ids)), f"{len(ids) - len(set(ids))} certificate(s) on two pages"
    assert len(pages) >= 2, f"{len(own)} certificates fit {len(pages)} page(s) of {_PAGE}"
    created = [c["creationDate"] for page in pages for c in page]
    assert created == sorted(created), "ascending pages are not in creationDate order"
    listed = {c["certificateId"]: (c["certificateArn"], c["status"])
              for page in pages for c in page if c["certificateId"] in own}
    want = {cid: (arn, "ACTIVE") for cid, arn in own.items()}
    assert listed == want, f"listed stack certificates {listed!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    for cid in own:
        gone = ("ResourceNotFoundException", f"CertificateId {cid} does not exist")
        expect_error(lambda cid=cid: iot.describe_certificate(certificateId=cid), *gone)
    after = until(lambda: _walk(iot), lambda p: not set(own) & set(_ids(p)))
    assert not set(own) & set(_ids(after)), "a deleted stack certificate is still listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
