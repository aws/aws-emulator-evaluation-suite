"""attach-policy-success-has-an-empty-body-and-a-repeat-attach-keeps-one-attachment."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-policy-success-has-an-empty-body-and-a-repeat-attach-keeps-one-attachment"
GROUP = "policies"
SERVICES = ["iot"]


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


def _retire_certificate(iot, cert_id: str) -> None:
    """A certificate is deletable once it is INACTIVE and nothing is attached to it."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _settled(read, want, what: str, budget_s: float = 60.0):
    """Re-run ``read`` until it returns ``want``; raise naming the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(1.5)


def _attached(iot, target: str) -> list:
    names, marker = [], None
    while True:
        kwargs = {"target": target, "pageSize": 100}
        if marker:
            kwargs["marker"] = marker
        page = iot.list_attached_policies(**kwargs)
        names += [p["policyName"] for p in page.get("policies", [])]
        marker = page.get("nextMarker")
        if not marker:
            return sorted(names)


def _targets(iot, policy: str, own: str) -> tuple:
    """(how many principals the policy is attached to, whether ``own`` is one of them)."""
    found, marker = [], None
    while True:
        kwargs = {"policyName": policy, "pageSize": 100}
        if marker:
            kwargs["marker"] = marker
        page = iot.list_targets_for_policy(**kwargs)
        found += page.get("targets", [])
        marker = page.get("nextMarker")
        if not marker:
            return len(found), own in found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A successful AttachPolicy answers 200 with no response body, and attaching the same policy
    to the same certificate again also succeeds without adding a second attachment.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_AttachPolicy.html
    """
    iot = ctx.client("iot")
    wire: list = []

    def _capture(http_response, **_kwargs) -> None:
        wire.append((http_response.status_code, http_response.content))

    iot.meta.events.register("after-call.iot.AttachPolicy", _capture)

    policy = ctx.unique_name("sim2real-attachbody-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "iot:Connect",
            "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:client/{policy}",
        }]}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy),
                             "ResourceNotFoundException"))

    cert = iot.create_keys_and_certificate(setAsActive=False)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id),
                             "ResourceNotFoundException"))

    first = iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))
    assert wire == [(200, b"")], f"the first AttachPolicy came back as {wire!r}, expected 200 and an empty body"
    assert set(first) == {"ResponseMetadata"}, (
        f"the first AttachPolicy parsed to members {sorted(set(first) - {'ResponseMetadata'})!r}"
    )

    _settled(lambda: _attached(iot, cert_arn), [policy],
             "ListAttachedPolicies for the certificate after the first attach")
    _settled(lambda: _targets(iot, policy, cert_arn), (1, True),
             "ListTargetsForPolicy after the first attach")

    iot.attach_policy(policyName=policy, target=cert_arn)
    assert wire == [(200, b""), (200, b"")], (
        f"the repeated AttachPolicy came back as {wire[1:]!r}, expected 200 and an empty body"
    )
    names = _attached(iot, cert_arn)
    assert names == [policy], (
        f"after the repeat attach the certificate lists {names!r}, expected the one policy {policy!r}"
    )
    count, present = _targets(iot, policy, cert_arn)
    assert (count, present) == (1, True), (
        f"after the repeat attach the policy targets {count} principal(s), certificate among "
        f"them: {present!r}; expected exactly the one certificate"
    )

    iot.detach_policy(policyName=policy, target=cert_arn)
    _settled(lambda: _attached(iot, cert_arn), [],
             "ListAttachedPolicies after one detach of the doubly attached policy")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
