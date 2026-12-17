"""describe-audit-suppression-returns-each-member-create-set."""
from __future__ import annotations

import datetime
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-audit-suppression-returns-each-member-create-set"
GROUP = "audit"
SERVICES = ["iot"]

_CHECK_NAME = "IOT_POLICY_OVERLY_PERMISSIVE_CHECK"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeAuditSuppression returns the check name, resource, description, expiration date and
    suppress-indefinitely flag a time-bounded CreateAuditSuppression set, each as given.
    """
    iot = ctx.client("iot")
    policy = ctx.unique_name("sim2real-suppressed-")
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:Publish",
                       "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:topic/sim2real/*"}],
    }
    created = iot.create_policy(
        policyName=policy, policyDocument=json.dumps(doc),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    assert created["policyVersionId"] == "1", (
        f"a new policy's first version id came back {created.get('policyVersionId')!r}, expected '1'"
    )

    resource = {"policyVersionIdentifier": {"policyName": policy,
                                            "policyVersionId": created["policyVersionId"]}}
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    expires = now + datetime.timedelta(days=5)
    description = "accepted while the device fleet is migrated"
    iot.create_audit_suppression(
        checkName=_CHECK_NAME,
        resourceIdentifier=resource,
        expirationDate=expires,
        suppressIndefinitely=False,
        description=description,
        clientRequestToken=uuid.uuid4().hex,
    )
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_audit_suppression(checkName=_CHECK_NAME, resourceIdentifier=resource),
        "ResourceNotFoundException",
    ))

    got = iot.describe_audit_suppression(checkName=_CHECK_NAME, resourceIdentifier=resource)
    assert got["checkName"] == _CHECK_NAME, f"checkName came back {got['checkName']!r}"
    assert got["resourceIdentifier"] == resource, (
        f"resourceIdentifier came back {got['resourceIdentifier']!r}, expected {resource!r}"
    )
    assert got["description"] == description, f"description came back {got['description']!r}"
    assert got["suppressIndefinitely"] is False, (
        f"suppressIndefinitely came back {got.get('suppressIndefinitely')!r}"
    )
    assert got["expirationDate"] == expires, (
        f"expirationDate came back {got['expirationDate']!r}, expected {expires!r}"
    )

    deadline = time.monotonic() + 60
    while True:
        listed = [
            s for page in iot.get_paginator("list_audit_suppressions").paginate(
                checkName=_CHECK_NAME, resourceIdentifier=resource)
            for s in page["suppressions"]
        ]
        if listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert len(listed) == 1, f"ListAuditSuppressions for the resource returned {listed!r}"
    assert listed[0]["expirationDate"] == expires and listed[0]["description"] == description, (
        f"the listed suppression disagrees with the create: {listed[0]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
