"""delete-data-protection-policy-identifier-outside-pattern-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-data-protection-policy-identifier-outside-pattern-rejected"
GROUP = "validation"
SERVICES = ["logs"]

_EMAIL = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; raises when the call is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _policy_text(logs, group: str) -> str:
    return logs.get_data_protection_policy(logGroupIdentifier=group).get("policyDocument", "")


def _drop_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDataProtectionPolicy refuses an identifier holding a character outside its pattern and
    leaves the policy in force, while a pattern-legal identifier naming the group removes it.
    """
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-ddpp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda name=group: _drop_group(logs, name))

    document = {
        "Name": "email-masking",
        "Version": "2021-06-01",
        "Statement": [
            {
                "Sid": "find",
                "DataIdentifier": [_EMAIL],
                "Operation": {"Audit": {"FindingsDestination": {}}},
            },
            {
                "Sid": "hide",
                "DataIdentifier": [_EMAIL],
                "Operation": {"Deidentify": {"MaskConfig": {}}},
            },
        ],
    }
    logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=json.dumps(document))
    before = _policy_text(logs, group)
    assert before and json.loads(before)["Name"] == "email-masking", (
        f"after PutDataProtectionPolicy the stored document was {before!r}"
    )

    illegal = group + "!"
    got = _refusal(lambda: logs.delete_data_protection_policy(logGroupIdentifier=illegal))
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'logGroupIdentifier' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [\\w#+=/:,.@-]*",
    )
    assert got == want, f"identifier with '!' gave {got!r}, expected {want!r}"

    kept = _policy_text(logs, group)
    assert kept == before, f"the refused delete changed the stored policy to {kept!r}"

    logs.delete_data_protection_policy(logGroupIdentifier=group)
    after = _policy_text(logs, group)
    assert after == "", f"after deleting by the group's name the stored policy is {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
