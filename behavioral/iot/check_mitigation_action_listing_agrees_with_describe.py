"""mitigation-action-listing-agrees-with-describe."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mitigation-action-listing-agrees-with-describe"
GROUP = "audit"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_PERMS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "iot:UpdateCertificate", "Resource": "*"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name()
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="deactivate-cert",
                        PolicyDocument=json.dumps(_PERMS))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deactivate-cert"),
        "NoSuchEntity",
    ))
    return arn


def _create_action(iot, name, role_arn):
    """CreateMitigationAction, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return iot.create_mitigation_action(
                actionName=name,
                roleArn=role_arn,
                actionParams={"updateDeviceCertificateParams": {"action": "DEACTIVATE"}},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _listed(iot, names):
    """Every UPDATE_DEVICE_CERTIFICATE action identifier named in ``names``, across all pages."""
    found = []
    token = None
    while True:
        kwargs = {"actionType": "UPDATE_DEVICE_CERTIFICATE", "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_mitigation_actions(**kwargs)
        found.extend(a for a in page["actionIdentifiers"] if a["actionName"] in names)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each mitigation action ListMitigationActions returns carries the same actionArn, actionName
    and creationDate as DescribeMitigationAction, and a deleted action leaves both views.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    role_arn = _make_role(ctx, iam)

    names = [ctx.unique_name(), ctx.unique_name()]
    created = {}
    for name in names:
        resp = _create_action(iot, name, role_arn)
        ctx.on_cleanup(_teardown(
            lambda n=name: iot.delete_mitigation_action(actionName=n),
            "ResourceNotFoundException",
        ))
        created[name] = resp

    deadline = time.monotonic() + 60
    listed = _listed(iot, set(names))
    while len(listed) < len(names) and time.monotonic() < deadline:
        time.sleep(2)
        listed = _listed(iot, set(names))
    by_name = {}
    for item in listed:
        assert item["actionName"] not in by_name, (
            f"action {item['actionName']!r} appeared twice across the listing pages: {listed!r}"
        )
        by_name[item["actionName"]] = item
    assert set(by_name) == set(names), (
        f"listing held {sorted(by_name)!r} of the two created actions {names!r}"
    )

    for name in names:
        item = by_name[name]
        desc = iot.describe_mitigation_action(actionName=name)
        assert desc["actionName"] == item["actionName"] == name, (
            f"names disagree: describe {desc['actionName']!r}, list {item['actionName']!r}"
        )
        assert desc["actionArn"] == item["actionArn"] == created[name]["actionArn"], (
            f"ARNs disagree for {name!r}: describe {desc['actionArn']!r}, "
            f"list {item['actionArn']!r}, create {created[name]['actionArn']!r}"
        )
        assert desc["actionArn"].endswith(f":mitigationaction/{name}"), (
            f"ARN {desc['actionArn']!r} does not end in the action's own name"
        )
        assert desc["creationDate"] == item["creationDate"], (
            f"creationDate for {name!r}: describe {desc['creationDate']!r}, "
            f"list {item['creationDate']!r}"
        )
        assert desc["actionType"] == "UPDATE_DEVICE_CERTIFICATE", (
            f"describe actionType {desc['actionType']!r}"
        )
        assert desc["actionId"] == created[name]["actionId"], (
            f"describe actionId differs from the id CreateMitigationAction returned for {name!r}"
        )

    gone = names[0]
    iot.delete_mitigation_action(actionName=gone)
    code, message = _error(lambda: iot.describe_mitigation_action(actionName=gone))
    assert code == "ResourceNotFoundException", f"describe of the deleted action gave {code!r}"
    message = message or ""
    assert message.startswith("No action with name ") and message.endswith(" is found"), (
        f"message was {message!r}"
    )

    deadline = time.monotonic() + 60
    remaining = {a["actionName"] for a in _listed(iot, set(names))}
    while gone in remaining and time.monotonic() < deadline:
        time.sleep(2)
        remaining = {a["actionName"] for a in _listed(iot, set(names))}
    assert remaining == {names[1]}, (
        f"after deleting one action the listing held {sorted(remaining)!r}, expected only the other"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
