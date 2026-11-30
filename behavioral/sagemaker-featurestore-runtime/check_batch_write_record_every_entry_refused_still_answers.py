"""batch-write-record-every-entry-refused-still-answers."""
from __future__ import annotations

import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "batch-write-record-every-entry-refused-still-answers"
GROUP = "batch-partial-failure"
SERVICES = ["sagemaker-featurestore-runtime"]


def _drop_group(sm, name: str) -> None:
    """Delete the feature group; it holds no key, role or bucket that must outlive it."""
    try:
        sm.delete_feature_group(FeatureGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _online_group(ctx, sm) -> str:
    """An online-only feature group keyed by ``order`` with event time ``placed``."""
    name = ctx.unique_name("sim2real-fsa-")
    sm.create_feature_group(
        FeatureGroupName=name,
        RecordIdentifierFeatureName="order",
        EventTimeFeatureName="placed",
        FeatureDefinitions=[
            {"FeatureName": "order", "FeatureType": "String"},
            {"FeatureName": "placed", "FeatureType": "Fractional"},
            {"FeatureName": "units", "FeatureType": "Integral"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(sm, n))
    deadline = time.monotonic() + 240
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=name)["FeatureGroupStatus"]
        if status == "Created":
            return name
        assert status == "Creating", f"feature group went to {status!r} instead of Created"
        time.sleep(2)
    raise AssertionError(f"feature group still {status!r} after 240 s")


def _stored(rt, group: str, order: str) -> dict | None:
    rec = rt.get_record(FeatureGroupName=group, RecordIdentifierValueAsString=order).get("Record")
    if rec is None:
        return None
    return {fv["FeatureName"]: fv["ValueAsString"] for fv in rec}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A BatchWriteRecord whose every entry is refused still answers 200, listing each entry in
    Errors[] with its own cause; nothing is stored, and the corrected batch then stores every entry.
    """
    sm = ctx.client("sagemaker")
    rt = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm)
    absent_group = ctx.unique_name("sim2real-fsa-none-")
    stamp = f"{time.time():.3f}"

    def rec(order: str, units: str) -> list:
        return [
            {"FeatureName": "order", "ValueAsString": order},
            {"FeatureName": "placed", "ValueAsString": stamp},
            {"FeatureName": "units", "ValueAsString": units},
        ]

    refused = [
        {"FeatureGroupName": absent_group, "Record": rec("ord-elsewhere", "1")},
        {
            "FeatureGroupName": group,
            "Record": rec("ord-extra", "2") + [{"FeatureName": "gift", "ValueAsString": "yes"}],
        },
        {
            "FeatureGroupName": group,
            "Record": [
                {"FeatureName": "order", "ValueAsString": "ord-undated"},
                {"FeatureName": "units", "ValueAsString": "3"},
            ],
        },
    ]
    resp = rt.batch_write_record(Entries=refused)

    status = resp["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"an all-refused batch answered HTTP {status}, expected 200"
    assert resp["UnprocessedEntries"] == [], (
        f"expected no unprocessed entries, got {resp['UnprocessedEntries']!r}"
    )
    errors = resp["Errors"]
    assert len(errors) == len(refused), (
        f"expected all {len(refused)} entries refused, got {len(errors)}: {[e['ErrorMessage'].replace(ctx.account, '<account>') for e in errors]!r}"
    )
    expected = {
        "ord-elsewhere": (
            "ValidationError",
            "Resource Not Found: Amazon SageMaker can't find a FeatureGroup with name "
            f"[arn:aws:sagemaker:{ctx.region}:{ctx.account}:feature-group/{absent_group}].",
        ),
        "ord-extra": (
            "ValidationError",
            "Validation Error: Provided values for Feature(s) contain invalid entries which "
            f"don't exist in FeatureGroup [{group}].",
        ),
        "ord-undated": (
            "ValidationError",
            "Validation Error: Provided Record doesn't contain a required FeatureValue. "
            "Provide a FeatureValue with the name [placed].",
        ),
    }
    sent = {e["Record"][0]["ValueAsString"]: e for e in refused}
    seen = set()
    for err in errors:
        orders = [fv["ValueAsString"] for fv in err["Entry"]["Record"] if fv["FeatureName"] == "order"]
        assert len(orders) == 1, f"a refused entry carries {len(orders)} order values: {err['Entry']['Record']!r}"
        order = orders[0]
        assert order in expected and order not in seen, (
            f"unexpected or repeated refused entry {order!r}; already seen {sorted(seen)!r}"
        )
        seen.add(order)
        assert err["Entry"] == sent[order], (
            f"refused entry {order!r} differs from the one sent: {err['Entry']['Record']!r}"
        )
        got = (err["ErrorCode"], err["ErrorMessage"])
        shown = got[1].replace(ctx.account, "<account>")
        assert got == expected[order], f"entry {order!r} refused with {got[0]!r}: {shown!r}"

    # legal neighbours: each entry corrected to target the existing group with defined features
    corrected = [
        {"FeatureGroupName": group, "Record": rec("ord-elsewhere-fixed", "1")},
        {"FeatureGroupName": group, "Record": rec("ord-extra-fixed", "2")},
        {"FeatureGroupName": group, "Record": rec("ord-undated-fixed", "3")},
    ]
    ok = rt.batch_write_record(Entries=corrected)
    assert ok["Errors"] == [] and ok["UnprocessedEntries"] == [], (
        f"the corrected batch was not fully accepted: {ok['Errors']!r} {ok['UnprocessedEntries']!r}"
    )
    deadline = time.monotonic() + 60
    pending = {"ord-elsewhere-fixed": "1", "ord-extra-fixed": "2", "ord-undated-fixed": "3"}
    while pending:
        for order, units in list(pending.items()):
            got = _stored(rt, group, order)
            if got is not None:
                assert got == {"order": order, "placed": stamp, "units": units}, f"{order!r} read {got!r}"
                del pending[order]
        if pending:
            assert time.monotonic() < deadline, f"{sorted(pending)!r} unreadable 60 s after the write"
            time.sleep(1)
    # the corrected entries are readable, so a stored refused entry would be readable too
    for order in ("ord-extra", "ord-undated"):
        leaked = _stored(rt, group, order)
        assert leaked is None, f"refused entry {order!r} was stored anyway: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
