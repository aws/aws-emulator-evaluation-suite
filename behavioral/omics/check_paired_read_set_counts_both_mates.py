"""paired-read-set-counts-both-mates."""
from __future__ import annotations

import gzip
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paired-read-set-counts-both-mates"
GROUP = "data-plane"
SERVICES = ["omics"]

_MATE1 = ["ACGTACGTAAGG", "TTGACCAGTCAA", "GGCATCGATCGA"]
_MATE2 = ["CCTTGACGTACG", "TTGACTGGTCAAT", "TCGATCGATGCCA"]


def _fastq(mate: int, seqs: list[str]) -> bytes:
    """A FASTQ file of ``seqs`` named as mate ``mate`` of each pair, every base at quality I."""
    lines: list[str] = []
    for i, seq in enumerate(seqs, 1):
        lines += [f"@frag{i}/{mate}", seq, "+", "I" * len(seq)]
    return ("\n".join(lines) + "\n").encode()


def _missing_ok(undo, *codes: str):
    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _remove_store(omics, store_id: str) -> None:
    """Delete the sequence store, waiting out a Conflict while its read sets finish deleting."""
    for attempt in range(10):
        try:
            omics.delete_sequence_store(id=store_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))


def _settled(omics, store_id: str, read_set_id: str, budget_s: float, cap_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] not in ("PROCESSING_UPLOAD", "ARCHIVED_PENDING", "ACTIVATING"):
            return meta
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"read set still {meta['status']!r} after {budget_s:.0f}s"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"read set still {meta['status']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _served(omics, store_id: str, read_set_id: str, source: str) -> bytes:
    raw = omics.get_read_set(
        sequenceStoreId=store_id, id=read_set_id, partNumber=1, file=source
    )["payload"].read()
    return gzip.decompress(raw)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A paired-end FASTQ read set counts the reads and bases of both mates, keeps each mate's
    file separately readable byte for byte, and stamps each file with the MD5 of its plain text.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-ompair-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda sid=store_id: _remove_store(omics, sid))

    mates = {"SOURCE1": _fastq(1, _MATE1), "SOURCE2": _fastq(2, _MATE2)}
    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="subject-paired",
        sampleId="sample-paired", name=ctx.unique_name("sim2real-ompair-rs-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    parts = []
    for source, text in mates.items():
        sent = omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=upload_id, partSource=source, partNumber=1,
            payload=gzip.compress(text),
        )
        parts.append({"partNumber": 1, "partSource": source, "checksum": sent["checksum"]})
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id, parts=parts
    )["readSetId"]
    ctx.on_cleanup(_missing_ok(
        lambda rid=read_set_id: omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[rid]),
        "ResourceNotFoundException",
    ))

    meta = _settled(omics, store_id, read_set_id, _budget_s(ctx, 300.0, 90), 300.0)
    assert meta["status"] == "ACTIVE", f"read set settled as {meta['status']!r}, expected ACTIVE"
    info = meta["sequenceInformation"]
    reads = len(_MATE1) + len(_MATE2)
    bases = sum(map(len, _MATE1 + _MATE2))
    assert info["totalReadCount"] == reads, (
        f"totalReadCount {info['totalReadCount']!r}, expected {reads} across both mates"
    )
    assert info["totalBaseCount"] == bases, (
        f"totalBaseCount {info['totalBaseCount']!r}, expected {bases} across both mates"
    )
    assert sorted(meta["files"]) == ["source1", "source2"], (
        f"read set files {sorted(meta['files'])!r}, expected source1 and source2"
    )

    etag = meta["etag"]
    assert etag["algorithm"] == "FASTQ_MD5up", f"etag algorithm {etag['algorithm']!r}"
    for source, text in mates.items():
        want = hashlib.md5(text).hexdigest()
        assert etag[source.lower()] == want, (
            f"{source} etag {etag[source.lower()]!r}, expected MD5 of the plain FASTQ {want!r}"
        )
        got = _served(omics, store_id, read_set_id, source)
        assert got == text, f"{source} served {got[:120]!r}, expected {text[:120]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
