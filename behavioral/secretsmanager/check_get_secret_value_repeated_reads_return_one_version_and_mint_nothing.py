"""get-secret-value-repeated-reads-return-one-version-and-mint-nothing."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-secret-value-repeated-reads-return-one-version-and-mint-nothing"
GROUP = "versioning"
SERVICES = ["secretsmanager"]


def _force_delete(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _view(answer: dict) -> tuple:
    return (answer["VersionId"], answer["SecretString"], tuple(sorted(answer["VersionStages"])),
            answer["CreatedDate"])


def _settled(sm, arn: str, stage: str, want: tuple) -> tuple:
    """Reads ``stage`` until three reads in a row return ``want``; raises after 60 s."""
    deadline = time.monotonic() + 60
    streak, last = 0, None
    while True:
        last = _view(sm.get_secret_value(SecretId=arn, VersionStage=stage))
        streak = streak + 1 if last[:3] == want else 0
        if streak == 3:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{stage} reads never settled on {want[1:]!r}; last {last[1:3]!r}")
        time.sleep(1)


def _versions(sm, arn: str) -> dict:
    """Every version id of the secret, deprecated ones included, mapped to its sorted stages."""
    found = {}
    token = None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = sm.list_secret_version_ids(SecretId=arn, IncludeDeprecated=True, **kwargs)
        for v in page["Versions"]:
            found[v["VersionId"]] = sorted(v.get("VersionStages", []))
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListSecretVersionIds kept returning NextToken after 20 pages")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Repeating GetSecretValue returns the same version, value and stages every time and creates no
    version; only PutSecretValue moves AWSCURRENT, and repeated reads then settle on the new value.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html
    """
    sm = ctx.client("secretsmanager")
    created = sm.create_secret(
        Name=ctx.unique_name("sim2real-reread-"), SecretString="first-value",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn, v1 = created["ARN"], created["VersionId"]
    ctx.on_cleanup(lambda a=arn: _force_delete(sm, a))

    reads = [_view(sm.get_secret_value(SecretId=arn)) for _ in range(3)]
    reads.append(_view(sm.get_secret_value(SecretId=arn, VersionStage="AWSCURRENT")))
    reads.append(_view(sm.get_secret_value(SecretId=arn, VersionId=v1)))
    assert len(set(reads)) == 1, f"five reads of one version disagreed: {[r[1:3] for r in reads]!r}"
    assert reads[0][:3] == (v1, "first-value", ("AWSCURRENT",)), f"the reads returned {reads[0][1:3]!r}"
    only = _versions(sm, arn)
    assert only == {v1: ["AWSCURRENT"]}, f"reads left {len(only)} version(s): {sorted(only.values())!r}"

    batch = [
        sm.batch_get_secret_value(SecretIdList=[arn])["SecretValues"] for _ in range(2)
    ]
    for answer in batch:
        assert [(s["VersionId"], s["SecretString"]) for s in answer] == [(v1, "first-value")], (
            f"BatchGetSecretValue returned values {[s['SecretString'] for s in answer]!r}"
        )

    v2 = sm.put_secret_value(SecretId=arn, SecretString="second-value")["VersionId"]
    assert v2 != v1, "PutSecretValue reused the first version id"

    current = _settled(sm, arn, "AWSCURRENT", (v2, "second-value", ("AWSCURRENT",)))
    assert current[3] >= reads[0][3], "the new version reports a CreatedDate before the first one"
    previous = _settled(sm, arn, "AWSPREVIOUS", (v1, "first-value", ("AWSPREVIOUS",)))
    assert previous[3] == reads[0][3], "the AWSPREVIOUS read reports a different CreatedDate"
    want = {v1: ["AWSPREVIOUS"], v2: ["AWSCURRENT"]}
    deadline = time.monotonic() + 60
    while (versions := _versions(sm, arn)) != want and time.monotonic() < deadline:
        time.sleep(1)
    assert versions == want, (
        f"after the put and the reads there are {len(versions)} version(s) with stages "
        f"{sorted(versions.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
