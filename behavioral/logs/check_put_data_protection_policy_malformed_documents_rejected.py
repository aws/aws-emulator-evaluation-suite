"""put-data-protection-policy-malformed-documents-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-data-protection-policy-malformed-documents-rejected"
GROUP = "data-protection"
SERVICES = ["logs"]

_EMAIL = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"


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


def _audit(identifiers: list, operation: dict | None = None, sid: str = "find") -> dict:
    return {
        "Sid": sid,
        "DataIdentifier": identifiers,
        "Operation": operation if operation is not None else {"Audit": {"FindingsDestination": {}}},
    }


def _mask(identifiers: list) -> dict:
    return {"Sid": "hide", "DataIdentifier": identifiers, "Operation": {"Deidentify": {"MaskConfig": {}}}}


def _doc(statements: list, version: str = "2021-06-01") -> str:
    return json.dumps({"Name": "mask-email", "Version": version, "Statement": statements})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutDataProtectionPolicy refuses a bare identifier name, a wrong Version, one or three
    statements, an empty Deidentify and empty DataIdentifier lists, while an Audit statement with an
    empty Audit object beside a Deidentify one is accepted and read back by GetDataProtectionPolicy.
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-dpp-refusals-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=group)))

    bare = logs.get_data_protection_policy(logGroupIdentifier=group)
    assert not bare.get("policyDocument"), f"a new group already reads a policy: {bare.get('policyDocument')!r}"

    accepted = _doc([_audit([_EMAIL], {"Audit": {}}), _mask([_EMAIL])])
    put = logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=accepted)
    assert put["logGroupIdentifier"] == group, f"PutDataProtectionPolicy echoed {put['logGroupIdentifier']!r}"
    held = logs.get_data_protection_policy(logGroupIdentifier=group)
    held_doc = json.loads(held["policyDocument"])
    assert held_doc["Statement"] == [_audit([_EMAIL], {"Audit": {}}), _mask([_EMAIL])], (
        f"GetDataProtectionPolicy returned statements {held_doc['Statement']!r}"
    )
    assert held_doc.get("Version") == "2021-06-01", f"stored Version is {held_doc.get('Version')!r}"

    cases = [
        (
            "bare identifier name",
            _doc([_audit(["EmailAddress"]), _mask(["EmailAddress"])]),
            "EmailAddress is not a valid Data Identifier",
        ),
        (
            "IAM policy Version",
            _doc([_audit([_EMAIL]), _mask([_EMAIL])], version="2012-10-17"),
            "Policy Version must be 2021-06-01",
        ),
        (
            "audit statement alone",
            _doc([_audit([_EMAIL])]),
            "Policy can only have two statements. One for Audit Operation and one for Deidentify Operation",
        ),
        (
            "three statements",
            _doc([_audit([_EMAIL]), _mask([_EMAIL]), _audit([_EMAIL], sid="find-again")]),
            "Policy can only have two statements. One for Audit Operation and one for Deidentify Operation",
        ),
        (
            "empty Deidentify",
            _doc([_audit([_EMAIL]), {"Sid": "hide", "DataIdentifier": [_EMAIL], "Operation": {"Deidentify": {}}}]),
            "Only one de-identify config is allowed",
        ),
        (
            "empty identifier lists",
            _doc([_audit([]), _mask([])]),
            "Statement DataIdentifier cannot be empty",
        ),
    ]
    for label, document, message in cases:
        got = _refused(
            lambda d=document: logs.put_data_protection_policy(logGroupIdentifier=group, policyDocument=d)
        )
        assert got == ("InvalidParameterException", message), f"{label}: PutDataProtectionPolicy answered {got!r}"

    after = json.loads(logs.get_data_protection_policy(logGroupIdentifier=group)["policyDocument"])
    assert after == held_doc, f"a refused document replaced the stored policy: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
