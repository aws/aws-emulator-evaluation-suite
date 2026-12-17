"""log-class-and-reserved-name-refusals-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-class-and-reserved-name-refusals-rejected"
GROUP = "log-classes"
SERVICES = ["logs"]

_STANDARD_ONLY = "This operation is only supported on the Standard log class."
_MASK_EMAIL = json.dumps(
    {
        "Name": "mask-email",
        "Version": "2021-06-01",
        "Statement": [
            {
                "Sid": "find",
                "DataIdentifier": ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],
                "Operation": {"Audit": {"FindingsDestination": {}}},
            },
            {
                "Sid": "hide",
                "DataIdentifier": ["arn:aws:dataprotection::aws:data-identifier/EmailAddress"],
                "Operation": {"Deidentify": {"MaskConfig": {}}},
            },
        ],
    }
)


def _gone_ok(undo):
    """Run ``undo``; only the log group's own not-found code counts as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` the call fails with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet AWS accepted it: {answer!r}")


def _read_group(logs, name: str) -> dict | None:
    """The DescribeLogGroups entry named exactly ``name``, or None when it does not exist."""
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        for item in page["logGroups"]:
            if item["logGroupName"] == name:
                return item
    return None


def _owned_group(ctx, logs, prefix: str, log_class: str) -> str:
    name = ctx.unique_name(prefix)
    logs.create_log_group(logGroupName=name, logGroupClass=log_class, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=name)))
    seen = _read_group(logs, name)
    assert seen is not None and seen.get("logGroupClass") == log_class, f"{log_class} group read back {seen!r}"
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Retention and data protection on a DELIVERY group and field indexes on an INFREQUENT_ACCESS
    group are refused (their reads too) where a Standard group accepts them; an empty index policy,
    reserved aws tag keys and AWS/ names are refused, and no refusal leaves state behind.
    """
    logs = ctx.client("logs")
    standard = _owned_group(ctx, logs, "sim2real-cls-std-", "STANDARD")
    delivery = _owned_group(ctx, logs, "sim2real-cls-dlv-", "DELIVERY")
    infrequent = _owned_group(ctx, logs, "sim2real-cls-ia-", "INFREQUENT_ACCESS")
    delivery_retention = _read_group(logs, delivery).get("retentionInDays")

    logs.put_retention_policy(logGroupName=standard, retentionInDays=7)
    assert _read_group(logs, standard).get("retentionInDays") == 7, "Standard group retention did not become 7"
    got = _refused(lambda: logs.put_retention_policy(logGroupName=delivery, retentionInDays=7))
    assert got == ("ValidationException", "This operation is not supported for Delivery log class"), (
        f"PutRetentionPolicy on a DELIVERY group answered {got!r}"
    )
    assert _read_group(logs, delivery).get("retentionInDays") == delivery_retention, (
        "the refused retention change altered the DELIVERY group's retention"
    )

    logs.put_data_protection_policy(logGroupIdentifier=standard, policyDocument=_MASK_EMAIL)
    assert logs.get_data_protection_policy(logGroupIdentifier=standard).get("policyDocument"), (
        "the Standard group reads back no data protection policy"
    )
    got = _refused(lambda: logs.put_data_protection_policy(logGroupIdentifier=delivery, policyDocument=_MASK_EMAIL))
    assert got == ("ValidationException", _STANDARD_ONLY), f"PutDataProtectionPolicy on DELIVERY answered {got!r}"
    got = _refused(lambda: logs.get_data_protection_policy(logGroupIdentifier=delivery))
    assert got == ("ValidationException", _STANDARD_ONLY), f"GetDataProtectionPolicy on DELIVERY answered {got!r}"
    std_status = _read_group(logs, standard).get("dataProtectionStatus")
    assert std_status == "ACTIVATED", f"the Standard group's dataProtectionStatus read {std_status!r}"
    dlv_status = _read_group(logs, delivery).get("dataProtectionStatus")
    assert dlv_status is None, f"the refused put left the DELIVERY group dataProtectionStatus {dlv_status!r}"

    fields = json.dumps({"Fields": ["requestId"]})
    logs.put_index_policy(logGroupIdentifier=standard, policyDocument=fields)
    indexed = logs.describe_index_policies(logGroupIdentifiers=[standard])["indexPolicies"]
    assert [json.loads(p["policyDocument"]) for p in indexed] == [{"Fields": ["requestId"]}], (
        f"the Standard group's index policies read back {indexed!r}"
    )
    got = _refused(lambda: logs.put_index_policy(logGroupIdentifier=infrequent, policyDocument=fields))
    assert got == ("ValidationException", _STANDARD_ONLY), f"PutIndexPolicy on INFREQUENT_ACCESS answered {got!r}"
    got = _refused(lambda: logs.describe_index_policies(logGroupIdentifiers=[infrequent]))
    assert got == ("ValidationException", _STANDARD_ONLY), (
        f"DescribeIndexPolicies on INFREQUENT_ACCESS answered {got!r}"
    )
    got = _refused(lambda: logs.put_index_policy(logGroupIdentifier=standard, policyDocument="{}"))
    assert got == ("InvalidParameterException", "Policy document should contain at least 1 field."), (
        f"PutIndexPolicy with an empty document answered {got!r}"
    )
    still = logs.describe_index_policies(logGroupIdentifiers=[standard])["indexPolicies"]
    assert [json.loads(p["policyDocument"]) for p in still] == [{"Fields": ["requestId"]}], (
        f"the refused empty document changed the index policy to {still!r}"
    )

    tagged = ctx.unique_name("sim2real-cls-tag-")
    # registered first: should the create be accepted, the group it made is still deleted
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=tagged)))
    got = _refused(lambda: logs.create_log_group(logGroupName=tagged, tags={"aws:x": "v"}))
    assert got == ("InvalidParameterException", "Tags starting with 'AWS:' are reserved for AWS use."), (
        f"CreateLogGroup with an aws: tag key answered {got!r}"
    )
    assert _read_group(logs, tagged) is None, "the group refused for its aws: tag key exists"

    reserved = "aws/" + ctx.unique_name("sim2real-cls-")
    # AWS refuses DeleteLogGroup under aws/ too, so only a group that exists is deleted
    ctx.on_cleanup(lambda: _read_group(logs, reserved) and logs.delete_log_group(logGroupName=reserved))
    got = _refused(lambda: logs.create_log_group(logGroupName=reserved, tags={"sim2real": CHECK}))
    assert got == ("InvalidParameterException", "Log groups starting with AWS/ are reserved for AWS."), (
        f"CreateLogGroup under aws/ answered {got!r}"
    )
    assert _read_group(logs, reserved) is None, "the group refused for its aws/ name exists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
