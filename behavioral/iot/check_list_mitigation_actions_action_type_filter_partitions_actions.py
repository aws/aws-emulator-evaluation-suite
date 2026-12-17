"""list-mitigation-actions-action-type-filter-partitions-actions."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mitigation-actions-action-type-filter-partitions-actions"
GROUP = "filtering"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "iot.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _names(iot, own: set[str], action_type: str | None) -> list[str]:
    """Own action names from every page of ListMitigationActions, filtered by type when given."""
    kwargs: dict = {"maxResults": 1}
    if action_type:
        kwargs["actionType"] = action_type
    seen: list[str] = []
    for _ in range(500):
        page = iot.list_mitigation_actions(**kwargs)
        seen.extend(a["actionName"] for a in page["actionIdentifiers"] if a["actionName"] in own)
        token = page.get("nextToken")
        if not token:
            return seen
        kwargs["nextToken"] = token
    raise AssertionError("ListMitigationActions had not ended after 500 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListMitigationActions with actionType lists only the actions of that type, so two actions of
    different types each appear under their own filter, once, and both appear unfiltered.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-mafilter-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    device = ctx.unique_name("sim2real-mafilter-dev-")
    ca = ctx.unique_name("sim2real-mafilter-ca-")
    params = {
        device: {"updateDeviceCertificateParams": {"action": "DEACTIVATE"}},
        ca: {"updateCACertificateParams": {"action": "DEACTIVATE"}},
    }
    for name, action_params in params.items():
        iot.create_mitigation_action(
            actionName=name,
            roleArn=role_arn,
            actionParams=action_params,
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(
                lambda n=name: iot.delete_mitigation_action(actionName=n),
                "ResourceNotFoundException",
            )
        )
    own = {device, ca}

    deadline = time.monotonic() + 60
    while True:
        everything = _names(iot, own, None)
        if set(everything) == own or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(everything) == sorted(own), (
        f"the unfiltered listing held own actions {everything!r}, expected each of {sorted(own)!r}"
    )

    by_device = _names(iot, own, "UPDATE_DEVICE_CERTIFICATE")
    assert by_device == [device], (
        f"actionType UPDATE_DEVICE_CERTIFICATE listed own actions {by_device!r}"
    )
    by_ca = _names(iot, own, "UPDATE_CA_CERTIFICATE")
    assert by_ca == [ca], f"actionType UPDATE_CA_CERTIFICATE listed own actions {by_ca!r}"
    by_other = _names(iot, own, "ENABLE_IOT_LOGGING")
    assert by_other == [], f"actionType ENABLE_IOT_LOGGING listed own actions {by_other!r}"

    described = iot.describe_mitigation_action(actionName=ca)
    assert described["actionType"] == "UPDATE_CA_CERTIFICATE", (
        f"DescribeMitigationAction reports actionType {described['actionType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
