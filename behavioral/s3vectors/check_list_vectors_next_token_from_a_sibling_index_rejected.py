"""list-vectors-next-token-from-a-sibling-index-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-vectors-next-token-from-a-sibling-index-rejected"
GROUP = "pagination"
SERVICES = ["s3vectors"]

_GONE = ("NotFoundException",)
_PER_INDEX = 3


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
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _walk(s3v, bucket: str, index: str, first_token: str | None = None) -> list[list[str]]:
    """Every page of keys, one key per page, starting from ``first_token`` when given."""
    pages: list[list[str]] = []
    token = first_token
    for _ in range(_PER_INDEX + 3):
        kw = {"vectorBucketName": bucket, "indexName": index, "maxResults": 1}
        if token:
            kw["nextToken"] = token
        resp = s3v.list_vectors(**kw)
        pages.append([v["key"] for v in resp["vectors"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListVectors on {index!r} still returned a nextToken after {len(pages)} pages")


def _until_listed(s3v, bucket: str, index: str, want: set[str]) -> None:
    deadline = time.monotonic() + 60
    while True:
        seen = {k for page in _walk(s3v, bucket, index) for k in page}
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"index lists {sorted(seen)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A ListVectors nextToken minted for one index is refused on its sibling, and the
    refusal leaves the token usable on the index that issued it, which then lists the rest.
    """
    s3v = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-s3v-tok-")
    s3v.create_vector_bucket(vectorBucketName=bucket, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: s3v.delete_vector_bucket(vectorBucketName=bucket), *_GONE))

    keys: dict[str, set[str]] = {}
    for label in ("issuer", "sibling"):
        index = f"{label}-idx"
        s3v.create_index(
            vectorBucketName=bucket,
            indexName=index,
            dataType="float32",
            dimension=2,
            distanceMetric="euclidean",
        )
        ctx.on_cleanup(
            _teardown(
                lambda i=index: s3v.delete_index(vectorBucketName=bucket, indexName=i), *_GONE
            )
        )
        keys[index] = {f"{label}-{n}" for n in range(_PER_INDEX)}
        s3v.put_vectors(
            vectorBucketName=bucket,
            indexName=index,
            vectors=[
                {"key": k, "data": {"float32": [float(n + 1), 0.5]}}
                for n, k in enumerate(sorted(keys[index]))
            ],
        )
    for index, want in keys.items():
        _until_listed(s3v, bucket, index, want)

    first = s3v.list_vectors(vectorBucketName=bucket, indexName="issuer-idx", maxResults=1)
    first_keys = [v["key"] for v in first["vectors"]]
    token = first.get("nextToken")
    assert len(first_keys) == 1 and token, (
        f"maxResults=1 over {_PER_INDEX} vectors gave keys {first_keys!r} and token present={bool(token)}"
    )

    got = _refusal(
        lambda: s3v.list_vectors(
            vectorBucketName=bucket, indexName="sibling-idx", maxResults=1, nextToken=token
        )
    )
    assert got == ("ValidationException", "Invalid page token"), (
        f"the issuer's token on the sibling index gave {got!r}, expected "
        "('ValidationException', 'Invalid page token')"
    )

    rest = _walk(s3v, bucket, "issuer-idx", first_token=token)
    resumed = first_keys + [k for page in rest for k in page]
    assert sorted(resumed) == sorted(keys["issuer-idx"]) and len(resumed) == _PER_INDEX, (
        f"resuming the issuer with its token after the refusal listed {resumed!r}, expected each of "
        f"{sorted(keys['issuer-idx'])!r} exactly once"
    )

    sibling = [k for page in _walk(s3v, bucket, "sibling-idx") for k in page]
    assert sorted(sibling) == sorted(keys["sibling-idx"]), (
        f"the sibling index's own pages listed {sibling!r}, expected {sorted(keys['sibling-idx'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
