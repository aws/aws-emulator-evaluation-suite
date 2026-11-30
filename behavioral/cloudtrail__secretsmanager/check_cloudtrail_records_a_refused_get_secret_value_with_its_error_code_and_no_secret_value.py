"""cloudtrail-records-a-refused-get-secret-value-with-its-error-code-and-no-secret-value."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudtrail-records-a-refused-get-secret-value-with-its-error-code-and-no-secret-value"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "secretsmanager"]

# Event history typically shows a management event within about 5 minutes; that is an average,
# so the wait allows several times as much.
_DELIVERY_BUDGET_S = 900.0
_FIRST_POLL_S = 2.0
_LONGEST_POLL_S = 30.0


def _events_naming(ct, event_name, since, match):
    """Event history records of ``event_name`` since ``since`` that ``match`` accepts."""
    found = []
    try:
        pages = ct.get_paginator("lookup_events").paginate(
            LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
            StartTime=since,
        )
        for page in pages:
            for entry in page.get("Events", []):
                record = json.loads(entry["CloudTrailEvent"])
                if match(record.get("requestParameters") or {}):
                    found.append(record)
    except ClientError as exc:
        # LookupEvents allows two calls a second per account; a throttled read is just "not yet".
        if exc.response["Error"]["Code"] != "ThrottlingException":
            raise
    return found


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A GetSecretValue refused for a missing staging label is recorded in CloudTrail with its
    error code beside the successful read; no record carries the secret value, and the
    CreateSecret record omits secretString.
    """
    sm, ct = ctx.client("secretsmanager"), ctx.client("cloudtrail")
    name = ctx.unique_name("sim2real-xsvc-trail-")
    value = ctx.unique_name("ledger-passphrase-")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    arn = sm.create_secret(
        Name=name, SecretString=value, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["ARN"]

    def _drop() -> None:
        try:
            sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)

    read = sm.get_secret_value(SecretId=arn)
    assert read["SecretString"] == value, "the current version did not return the stored value"
    try:
        stray = sm.get_secret_value(SecretId=arn, VersionStage="AWSPENDING")
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a read of an unattached label returned version {stray.get('VersionId')!r}")
    assert refused == (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret value for staging label: AWSPENDING",
    ), f"reading the AWSPENDING label of a fresh secret gave {refused!r}"

    budget = min(_DELIVERY_BUDGET_S, max((ctx.time_left() or _DELIVERY_BUDGET_S) - 60.0, 60.0))
    deadline = time.monotonic() + budget
    pause = _FIRST_POLL_S
    while True:
        reads = _events_naming(ct, "GetSecretValue", since, lambda p: p.get("secretId") == arn)
        creates = _events_naming(ct, "CreateSecret", since, lambda p: p.get("name") == name)
        if len(reads) >= 2 and creates:
            break
        assert time.monotonic() < deadline, (
            f"within {budget:.0f} s event history held {len(reads)} GetSecretValue and "
            f"{len(creates)} CreateSecret record(s) for the secret"
        )
        time.sleep(pause)
        pause = min(pause * 2, _LONGEST_POLL_S)

    by_outcome = {r.get("errorCode"): r for r in reads}
    assert set(by_outcome) == {None, "ResourceNotFoundException"}, (
        f"GetSecretValue records carried error codes {sorted(map(str, by_outcome))!r}"
    )
    failed, served = by_outcome["ResourceNotFoundException"], by_outcome[None]
    assert failed["requestParameters"].get("versionStage") == "AWSPENDING", (
        f"the refused read recorded request parameters {failed['requestParameters']!r}"
    )
    assert failed.get("errorMessage") == refused[1], (
        f"the refused read recorded the message {failed.get('errorMessage')!r}"
    )
    for record in (failed, served):
        assert record["eventSource"] == "secretsmanager.amazonaws.com", repr(record["eventSource"])
        assert record["readOnly"] is True, f"a GetSecretValue record had readOnly {record['readOnly']!r}"
        assert record.get("responseElements") is None, "a GetSecretValue record carries a response"
    for record in reads + creates:
        assert value not in json.dumps(record), f"the {record['eventName']} record carries the secret value"
    recorded = creates[0]["requestParameters"]
    assert "secretString" not in recorded, (
        f"CreateSecret recorded a secretString parameter among {sorted(recorded)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
