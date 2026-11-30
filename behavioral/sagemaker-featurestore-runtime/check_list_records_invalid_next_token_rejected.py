"""list-records-invalid-next-token-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-records-invalid-next-token-rejected"
GROUP = "batch-operations"
SERVICES = ["sagemaker-featurestore-runtime"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListRecords refuses a NextToken it never issued with ValidationError, while the token a
    one-item page returned resumes the listing to cover every stored identifier."""
    sm = ctx.client("sagemaker")
    fsr = ctx.client("sagemaker-featurestore-runtime")
    group = _online_group(ctx, sm, "fsr-token")
    _until_created(sm, group)
    stamp = str(time.time())
    keys = {"alpha", "bravo", "charlie"}
    for key in sorted(keys):
        fsr.put_record(FeatureGroupName=group, Record=_row(key, stamp, "slate"))

    def walk():
        found, token, pages = [], None, 0
        while pages < 10:
            kwargs = {"FeatureGroupName": group, "MaxResults": 1}
            if token:
                kwargs["NextToken"] = token
            page = fsr.list_records(**kwargs)
            pages += 1
            found.extend(page["RecordIdentifiers"])
            token = page.get("NextToken")
            if not token:
                break
        return found, pages

    found, pages = _eventually(walk, lambda fp: set(fp[0]) == keys)
    assert sorted(found) == sorted(keys), f"paging one at a time listed {sorted(found)!r}"
    assert pages >= 3, f"three identifiers at MaxResults=1 came back in {pages} page(s)"

    got = _refusal(lambda: fsr.list_records(FeatureGroupName=group, NextToken="not-a-real-token"))
    want = ("ValidationError", "Invalid pagination token")
    assert got == want, f"an unissued NextToken answered {got!r}, expected {want!r}"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_group(sm, group):
    try:
        sm.delete_feature_group(FeatureGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFound":
            raise


def _online_group(ctx, sm, label):
    """An online-only feature group keyed by ``key`` with event time ``ts`` and a ``shade`` feature."""
    group = ctx.unique_name(f"sim2real-{label}-")
    sm.create_feature_group(
        FeatureGroupName=group,
        RecordIdentifierFeatureName="key",
        EventTimeFeatureName="ts",
        FeatureDefinitions=[
            {"FeatureName": "key", "FeatureType": "String"},
            {"FeatureName": "ts", "FeatureType": "Fractional"},
            {"FeatureName": "shade", "FeatureType": "String"},
        ],
        OnlineStoreConfig={"EnableOnlineStore": True},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_group(sm, g))
    return group


def _until_created(sm, group, budget_s=300.0):
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = sm.describe_feature_group(FeatureGroupName=group)["FeatureGroupStatus"]
        if status == "Created":
            return
        if status == "CreateFailed":
            break
        time.sleep(2)
    raise AssertionError(f"feature group never reached Created; last status {status!r}")


def _row(key, ts, shade=None):
    row = [{"FeatureName": "key", "ValueAsString": key}, {"FeatureName": "ts", "ValueAsString": ts}]
    if shade is not None:
        row.append({"FeatureName": "shade", "ValueAsString": shade})
    return row


def _eventually(read, ready, budget_s=30.0):
    """Re-run ``read`` until ``ready`` holds of its answer; raise with the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if ready(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"condition never held within {budget_s}s; last answer {got!r}")
        time.sleep(1)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
