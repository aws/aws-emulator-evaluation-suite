"""s3t-invalid-namespace-rejected-by-create-but-notfound-elsewhere."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "s3t-invalid-namespace-rejected-by-create-but-notfound-elsewhere"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

def _paginate(client, op, key, **kwargs):
    """Every page of a list op."""
    out, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = getattr(client, op)(**kwargs, **extra)
        out.extend(page.get(key) or [])
        token = page.get("continuationToken")
        if not token:
            return out


def _drain_and_delete(ctx, arn):
    """Teardown for one table bucket: empty it, then delete it.

    S3 Tables refuses to delete a non-empty bucket or namespace, so the single registration walks
    the children. Registered immediately after the bucket is created, so nothing it owns can
    outlive a failing assertion.
    """

    def _cleanup() -> None:
        s3t = ctx.client("s3tables")
        for table in _paginate(s3t, "list_tables", "tables", tableBucketARN=arn):
            s3t.delete_table(
                tableBucketARN=arn, namespace=table["namespace"][0], name=table["name"]
            )
        for ns in _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn):
            s3t.delete_namespace(tableBucketARN=arn, namespace=ns["namespace"][0])
        s3t.delete_table_bucket(tableBucketARN=arn)

    return _cleanup


def _settle(fetch, expected, what, *, deadline_s=60.0, interval_s=1.0):
    """Poll a listing to an expected cardinality, then return its rows.

    S3 Tables listings are eventually consistent: ListTables can return an empty page for a second
    after CreateTable returned its ARN, so asserting the first read is a race against the service
    rather than a fidelity claim. The deadline is bounded, so a genuinely wrong count still fails
    and the message quotes what was there.
    """
    deadline = time.monotonic() + deadline_s
    while True:
        rows = fetch()
        if len(rows) == expected:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what}: the listing settled at {len(rows)} rows after {deadline_s}s, expected "
                f"{expected}: {rows!r}"
            )
        time.sleep(interval_s)

def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The AWS (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


_INVALID_NAME_MESSAGE = (
    "The specified namespace name isn’t valid. Specify a different namespace name, and then try "
    "again."
)
_NOT_FOUND_MESSAGE = "The specified namespace does not exist."


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """CreateNamespace format-checks an uppercase name and rejects it with BadRequestException,
    but GetNamespace, DeleteNamespace, CreateTable and ListTables treat the identical string as a
    lookup key and answer the same NotFoundException an absent valid name gets.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    invalid = "Analytics"

    create_code, create_message = _error(
        s3t.create_namespace, tableBucketARN=arn, namespace=[invalid]
    )
    assert create_code == "BadRequestException", (
        f"creating a namespace named {invalid!r} was rejected with {create_code!r}; real S3 "
        f"Tables answers BadRequestException for a name outside lowercase, digits and underscore"
    )
    assert create_message == _INVALID_NAME_MESSAGE, create_message

    for op, kwargs in (
        ("get_namespace", dict(tableBucketARN=arn, namespace=invalid)),
        ("delete_namespace", dict(tableBucketARN=arn, namespace=invalid)),
        (
            "create_table",
            dict(tableBucketARN=arn, namespace=invalid, name="orders", format="ICEBERG"),
        ),
        ("list_tables", dict(tableBucketARN=arn, namespace=invalid)),
    ):
        code, message = _error(getattr(s3t, op), **kwargs)
        assert code == "NotFoundException", (
            f"{op} against the namespace {invalid!r}, which CreateNamespace just refused to make, "
            f"was rejected with {code!r}; unlike CreateNamespace, {op} never format-checks the "
            f"namespace it is handed, it only looks it up, and nothing by that name was ever "
            f"created, so the answer is the same not-found a valid but absent name would get"
        )
        assert message == _NOT_FOUND_MESSAGE, f"{op}: {message!r}"

    accepted = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[accepted])
    present = sorted(
        n["namespace"] for n in _settle(
            lambda: _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn),
            1,
            "ListNamespaces after five refusals and one accepted create",
        )
    )
    assert present == [[accepted]], (
        f"the bucket holds namespaces {present!r}; only the single lowercase element was accepted, "
        f"so none of the five refusals above may have landed a namespace"
    )
    tables = _paginate(s3t, "list_tables", "tables", tableBucketARN=arn)
    assert tables == [], (
        f"the bucket lists tables {tables!r}; the rejected CreateTable call must not have created "
        f"'orders' in the never-created 'Analytics' namespace"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
