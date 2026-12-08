"""deploy-iot-policy-principal-attachment-gates-policy-delete-until-dropped."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "deploy-iot-policy-principal-attachment-gates-policy-delete-until-dropped"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

# ---- CloudFormation helpers ----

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


# ---- Check-specific: the template, then run(). ----

_TOPIC_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "iot:Publish",
                   "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iot:${AWS::Region}:"
                                           "${AWS::AccountId}:topic/sim2real/telemetry"}}],
}


def _device_csr(common_name):
    """PEM of a CSR for a throwaway RSA key generated for this run only."""
    require_tools("openssl")
    with tempfile.TemporaryDirectory() as work:
        key_path = os.path.join(work, "k.pem")
        csr_path = os.path.join(work, "r.pem")
        subprocess.run(
            ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj",
             f"/CN={common_name}", "-keyout", key_path, "-out", csr_path],
            check=True, capture_output=True, timeout=60,
        )
        with open(csr_path) as fh:
            return fh.read()


def _template(policy_name, csr, attached):
    resources = {
        "TelemetryPolicy": {"Type": "AWS::IoT::Policy", "Properties": {
            "PolicyName": policy_name, "PolicyDocument": _TOPIC_POLICY}},
        "DeviceCert": {"Type": "AWS::IoT::Certificate", "Properties": {
            "CertificateSigningRequest": csr, "Status": "ACTIVE"}},
    }
    outputs = {
        "CertArn": {"Value": {"Fn::GetAtt": ["DeviceCert", "Arn"]}},
        "PolicyArn": {"Value": {"Fn::GetAtt": ["TelemetryPolicy", "Arn"]}},
    }
    if attached:
        resources["Grant"] = {"Type": "AWS::IoT::PolicyPrincipalAttachment", "Properties": {
            "PolicyName": {"Ref": "TelemetryPolicy"},
            "Principal": {"Fn::GetAtt": ["DeviceCert", "Arn"]},
        }}
        outputs["GrantRef"] = {"Value": {"Ref": "Grant"}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _expect_gone(fn, code, message, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it is refused, then assert exactly ``(code, message)``."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError as exc:
            got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
            assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _refused(fn):
    """``(Error.Code, Error.Message)`` of the ClientError ``fn()`` raises; a success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _placeheld(err, **held):
    """``(code, message)`` with each value the run chose replaced by ``<its key>``.

    The message is then compared exactly; a value AWS left out leaves no placeholder and fails.
    """
    code, message = err
    for key, value in held.items():
        message = message.replace(value, f"<{key}>")
    return code, message


def _policies_on(iot, cert_arn):
    """ListAttachedPolicies(target=cert), every page, as sorted (name, arn) pairs."""
    found, kw = [], {"target": cert_arn, "pageSize": 50}
    while True:
        page = iot.list_attached_policies(**kw)
        found += [(p["policyName"], p["policyArn"]) for p in page["policies"]]
        if not page.get("nextMarker"):
            return sorted(found)
        kw["marker"] = page["nextMarker"]


def _targets_of(iot, policy_name):
    """ListTargetsForPolicy, every page, sorted."""
    found, kw = [], {"policyName": policy_name, "pageSize": 50}
    while True:
        page = iot.list_targets_for_policy(**kw)
        found += page["targets"]
        if not page.get("nextMarker"):
            return sorted(found)
        kw["marker"] = page["nextMarker"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stack-declared policy attachment is listed on the certificate and the policy, blocks
    DeletePolicy while it exists, and an update dropping it detaches the same live policy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-iot-policyprincipalattachment.html
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-ppa-gate-")
    policy_name = ctx.unique_name("sim2real-ppa-gate-pol-")
    csr = _device_csr(ctx.unique_name("sim2real-ppa-dev-"))

    stack_id = create_stack(ctx, cf, stack, _template(policy_name, csr, True))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    cert_arn, policy_arn = out["CertArn"], out["PolicyArn"]
    partition = stack_id.split(":")[1]
    want_arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:policy/{policy_name}"
    assert policy_arn == want_arn, f"policy GetAtt Arn {policy_arn!r}, expected {want_arn!r}"

    # The attachment's Ref joins its two identifying properties.
    assert out["GrantRef"] == f"{policy_name}|{cert_arn}", (
        f"attachment Ref {out['GrantRef']!r} is not '<policy>|<certificate arn>'"
    )
    on_cert = until(lambda: _policies_on(iot, cert_arn), bool)
    assert on_cert == [(policy_name, want_arn)], f"ListAttachedPolicies(cert) {on_cert!r}"
    targets = until(lambda: _targets_of(iot, policy_name), bool)
    assert targets == [cert_arn], f"ListTargetsForPolicy lists {len(targets)} unexpected targets"

    # The use: an attached policy cannot be deleted.
    got = _refused(lambda: iot.delete_policy(policyName=policy_name))
    assert _placeheld(got, policy=policy_name) == (
        "DeleteConflictException",
        "The policy cannot be deleted as the policy is attached to one or more "
        "principals (name=<policy>)"), f"DeletePolicy while attached: {got!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(policy_name, csr, False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"attachment-dropping update ended {status!r}"
    left = until(lambda: _policies_on(iot, cert_arn), lambda r: r == [])
    assert left == [], f"certificate still lists {left!r}"
    gone = until(lambda: _targets_of(iot, policy_name), lambda r: r == [])
    assert gone == [], f"ListTargetsForPolicy still lists {len(gone)} targets"
    version = iot.get_policy(policyName=policy_name)
    want_doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "iot:Publish",
        "Resource": f"arn:{partition}:iot:{ctx.region}:{ctx.account}:topic/sim2real/telemetry"}]}
    got_doc = json.loads(version["policyDocument"])
    assert (version["policyArn"], got_doc) == (want_arn, want_doc), (
        f"after the detach GetPolicy reads {version['policyArn']!r} with {got_doc!r}"
    )
    cert_id = cert_arn.rsplit("/", 1)[1]
    cert = iot.describe_certificate(certificateId=cert_id)["certificateDescription"]
    assert cert["status"] == "ACTIVE", f"certificate status {cert['status']!r} after the detach"

    delete_stack(cf, stack_id)
    _expect_gone(lambda: iot.get_policy(policyName=policy_name),
                 "ResourceNotFoundException", "Policy default version not found")
    got = _refused(lambda: iot.describe_certificate(certificateId=cert_id))
    assert _placeheld(got, certificate_id=cert_id) == (
        "ResourceNotFoundException", "CertificateId <certificate_id> does not exist"), (
        f"DescribeCertificate after the stack delete: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
