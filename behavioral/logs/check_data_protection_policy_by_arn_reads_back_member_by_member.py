"""data-protection-policy-by-arn-reads-back-member-by-member."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-protection-policy-by-arn-reads-back-member-by-member"
GROUP = "data-protection"
SERVICES = ["logs"]

_IDENTIFIERS = ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(name: str) -> dict:
    """An audit-and-mask policy for e-mail addresses whose Name is ``name``."""
    return {
        "Name": name,
        "Description": "mask e-mail addresses",
        "Version": "2021-06-01",
        "Statement": [
            {"Sid": "audit", "DataIdentifier": _IDENTIFIERS,
             "Operation": {"Audit": {"FindingsDestination": {}}}},
            {"Sid": "redact", "DataIdentifier": _IDENTIFIERS,
             "Operation": {"Deidentify": {"MaskConfig": {}}}},
        ],
    }


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A data protection policy put through the log group's ARN reads back by name with the
    same document, the put's timestamp and the group's status turned to ACTIVATED.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-dpp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
              if g["logGroupName"] == group]
    assert len(listed) == 1, f"the created group is listed {len(listed)} time(s)"
    arn = listed[0]["logGroupArn"]
    assert arn == f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}", (
        "the group's logGroupArn does not have the log-group ARN form"
    )
    assert "dataProtectionStatus" not in listed[0], (
        f"a new group already reports dataProtectionStatus {listed[0]['dataProtectionStatus']!r}"
    )

    document = _policy(group)
    put = logs.put_data_protection_policy(logGroupIdentifier=arn,
                                          policyDocument=json.dumps(document))
    ctx.on_cleanup(_teardown(lambda: logs.delete_data_protection_policy(logGroupIdentifier=group),
                             "ResourceNotFoundException"))

    got = logs.get_data_protection_policy(logGroupIdentifier=group)
    assert got["logGroupIdentifier"] == group, (
        f"a read by name answered logGroupIdentifier {got['logGroupIdentifier']!r}, "
        f"expected {group!r}"
    )
    stored = json.loads(got["policyDocument"])
    for member in ("Name", "Description", "Version", "Statement"):
        assert stored.get(member) == document[member], (
            f"policy member {member} read back as {stored.get(member)!r}, "
            f"expected {document[member]!r}"
        )
    assert got["lastUpdatedTime"] == put["lastUpdatedTime"], (
        f"lastUpdatedTime read back as {got['lastUpdatedTime']!r}, "
        f"the put answered {put['lastUpdatedTime']!r}"
    )

    status = [g.get("dataProtectionStatus") for g in
              logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
              if g["logGroupName"] == group]
    assert status == ["ACTIVATED"], (
        f"after the put the group's dataProtectionStatus is {status!r}, expected ['ACTIVATED']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
