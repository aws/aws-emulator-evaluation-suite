"""export-client-token-reused-for-other-domain-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-client-token-reused-for-other-domain-rejected"
GROUP = "idempotency"
SERVICES = ["simpledbv2"]

_MISMATCH = "Idempotent request failed due to parameter mismatch."


def _assert_export_arn(ctx, arn, domain: str) -> None:
    """An export ARN names the Region, the account and the domain, ending in export/<id>."""
    shape = (
        rf"arn:aws:sdb:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
        rf"domain/{re.escape(domain)}/export/[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    )
    assert isinstance(arn, str) and re.fullmatch(shape, arn), (
        f"export ARN {arn!r} for {domain} does not match {shape!r}"
    )


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_settled(v2, arns, budget_s: float) -> dict:
    """Each export's terminal status; an export still PENDING or IN_PROGRESS at the deadline raises."""
    deadline = time.monotonic() + budget_s
    settled: dict = {}
    while True:
        for arn in arns:
            if arn not in settled:
                status = v2.get_export(exportArn=arn)["exportStatus"]
                if status not in ("PENDING", "IN_PROGRESS"):
                    settled[arn] = status
        if len(settled) == len(arns):
            return settled
        if time.monotonic() > deadline:
            raise AssertionError(f"exports not terminal after {budget_s:.0f}s: {settled!r}")
        time.sleep(2)


def _drain_bucket(s3, bucket: str) -> None:
    for _ in range(10):
        keys = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
        if not keys:
            s3.delete_bucket(Bucket=bucket)
            return
        result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in keys]})
        if result.get("Errors"):
            raise AssertionError(f"objects not deleted from {bucket}: {result['Errors'][:3]!r}")
    raise AssertionError(f"bucket {bucket} still held objects after 10 delete rounds")


def _export_ids(v2, domain: str) -> list:
    pages = []
    kwargs = {"domainName": domain}
    for _ in range(20):
        page = v2.list_exports(**kwargs)
        pages.extend(s["exportArn"] for s in page["exportSummaries"])
        if not page.get("nextToken"):
            return pages
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError(f"ListExports for {domain} did not end within 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A client token that started one domain's export is refused with ConflictException for a
    second domain, which gets no export, while the first domain's replay still returns its export.

    Reference: https://docs.aws.amazon.com/AmazonSimpleDB/latest/DeveloperGuide/SDB_API_StartDomainExport.html
    """
    sdb = ctx.client("sdb")
    v2 = ctx.client("simpledbv2")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-sdbtok-").lower()
    placement = {}
    if ctx.region != "us-east-1":
        placement = {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    first = ctx.unique_name("sim2real-behav-sdbtok-a-")
    second = ctx.unique_name("sim2real-behav-sdbtok-b-")
    started: list = []
    for domain in (first, second):
        sdb.create_domain(DomainName=domain)
        ctx.on_cleanup(
            _teardown(lambda d=domain: sdb.delete_domain(DomainName=d), "NoSuchDomain")
        )
        sdb.put_attributes(
            DomainName=domain,
            ItemName="row-1",
            Attributes=[{"Name": "owner", "Value": domain}],
        )
    # Neither domain nor bucket can go until every export written into them is terminal.
    ctx.on_cleanup(lambda: _wait_settled(v2, list(started), 50.0))

    token = ctx.unique_name("tok-")
    original = v2.start_domain_export(
        clientToken=token, domainName=first, s3Bucket=bucket, s3KeyPrefix="tokens"
    )
    started.append(original["exportArn"])
    _assert_export_arn(ctx, original["exportArn"], first)

    try:
        got = _refusal(
            lambda: v2.start_domain_export(
                clientToken=token, domainName=second, s3Bucket=bucket, s3KeyPrefix="tokens"
            )
        )
        assert got == ("ConflictException", _MISMATCH), (
            f"reusing the token for domain {second} gave {got!r}, "
            f"expected ('ConflictException', {_MISMATCH!r})"
        )
        assert _export_ids(v2, second) == [], (
            f"the refused request left exports on {second}: {_export_ids(v2, second)!r}"
        )

        replay = v2.start_domain_export(
            clientToken=token, domainName=first, s3Bucket=bucket, s3KeyPrefix="tokens"
        )
        assert replay["exportArn"] == original["exportArn"], (
            f"replaying the original request returned {replay['exportArn']!r}, "
            f"not the export it started, {original['exportArn']!r}"
        )

        fresh = v2.start_domain_export(
            clientToken=ctx.unique_name("tok-"), domainName=second, s3Bucket=bucket,
            s3KeyPrefix="tokens",
        )
        started.append(fresh["exportArn"])
        _assert_export_arn(ctx, fresh["exportArn"], second)
        assert fresh["exportArn"] != original["exportArn"], (
            f"a fresh token for {second} returned the first domain's export {fresh['exportArn']!r}"
        )
        assert _export_ids(v2, first) == [original["exportArn"]], (
            f"{first} lists exports {_export_ids(v2, first)!r}, expected only {original['exportArn']!r}"
        )
        assert _export_ids(v2, second) == [fresh["exportArn"]], (
            f"{second} lists exports {_export_ids(v2, second)!r}, expected only {fresh['exportArn']!r}"
        )
    finally:
        # Settled before the cleanup runs, so a failed assertion still leaves nothing exporting.
        settled = _wait_settled(v2, list(started), max(60.0, ctx.time_left() - 90))
    assert set(settled.values()) == {"SUCCEEDED"}, f"export outcomes were {settled!r}"
    for arn, domain in ((original["exportArn"], first), (fresh["exportArn"], second)):
        export_id = arn.rsplit("/", 1)[-1]
        prefix = f"tokens/AWSSimpleDB/{export_id}/{domain}/"
        keys = [
            o["Key"]
            for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])
        ]
        if not keys:
            written = [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]
            raise AssertionError(
                f"export of {domain} wrote nothing under {prefix!r}; the bucket holds {written[:5]!r}"
            )
        detail = v2.get_export(exportArn=arn)
        assert detail["domainName"] == domain, (
            f"GetExport of the {domain} export names domain {detail['domainName']!r}"
        )
    kept = v2.get_export(exportArn=original["exportArn"])["clientToken"]
    assert kept == token, f"the first export reports client token {kept!r}, not the one it was started with"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
