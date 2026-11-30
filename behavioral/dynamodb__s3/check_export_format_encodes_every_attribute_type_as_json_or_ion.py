"""export-format-encodes-every-attribute-type-as-json-or-ion."""
from __future__ import annotations

import base64
import gzip
import json
import time
from decimal import Context, Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-format-encodes-every-attribute-type-as-json-or-ion"
GROUP = "export"
SERVICES = ["dynamodb", "s3"]

#: Upper bound on the two concurrent full exports; each takes several minutes on AWS.
_EXPORT_CAP_S = 1500

_ITEMS = [
    {
        "pk": {"S": "every-type"},
        "text": {"S": "café ✓ line\nbreak"},
        "neg": {"N": "-12.5"},
        "huge": {"N": "123456789012345678901234567890"},
        "raw": {"B": b"\x00\x01\xfe\xff"},
        "yes": {"BOOL": True},
        "nil": {"NULL": True},
        "colours": {"SS": ["red", "blue"]},
        "scores": {"NS": ["1", "2.5"]},
        "chunks": {"BS": [b"\x01", b"\x02\x03"]},
        "mixed": {"L": [{"S": "a"}, {"N": "3"}, {"BOOL": False}, {"NULL": True}]},
        "nested": {"M": {"inner": {"S": "x"}, "deeper": {"M": {"n": {"N": "7"}}}}},
    },
    {"pk": {"S": "plain-1"}, "text": {"S": "one"}},
    {"pk": {"S": "plain-2"}, "neg": {"N": "0"}},
]


def _canonical(value: dict):
    """One attribute value as DynamoDB JSON with binaries base64 and set members sorted."""
    (kind, inner), = value.items()
    if kind == "B":
        return {"B": base64.b64encode(inner).decode() if isinstance(inner, bytes) else inner}
    if kind == "BS":
        return {"BS": sorted(base64.b64encode(v).decode() if isinstance(v, bytes) else v
                             for v in inner)}
    if kind in ("SS", "NS"):
        return {kind: sorted(inner)}
    if kind == "L":
        return {"L": [_canonical(v) for v in inner]}
    if kind == "M":
        return {"M": {k: _canonical(v) for k, v in inner.items()}}
    return {kind: inner}


def _number(text: str) -> str:
    """A DynamoDB number in one spelling, so 7, 7. and 70d-1 compare equal."""
    return str(Decimal(text).normalize(Context(prec=60)))


def _item_text(item: dict) -> str:
    def norm(value: dict):
        (kind, inner), = value.items()
        if kind == "N":
            return {"N": _number(inner)}
        if kind == "NS":
            return {"NS": sorted(_number(v) for v in inner)}
        if kind == "L":
            return {"L": [norm(v) for v in inner]}
        if kind == "M":
            return {"M": {k: norm(v) for k, v in inner.items()}}
        return value

    canon = {k: _canonical(v) for k, v in item.items()}
    return json.dumps({k: norm(v) for k, v in canon.items()}, sort_keys=True)


_ION_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "f": "\f",
                "v": "\v", '"': '"', "'": "'", "\\": "\\", "/": "/", "?": "?"}
_ION_SETS = {"$dynamodb_SS": "SS", "$dynamodb_NS": "NS", "$dynamodb_BS": "BS"}


class _IonText:
    """Decodes the Ion text subset an export line uses into DynamoDB typed values."""

    def __init__(self, text: str):
        self.s, self.i = text, 0

    def _ws(self) -> None:
        while self.i < len(self.s) and self.s[self.i] in " \t\r\n":
            self.i += 1

    def _quoted(self, quote: str) -> str:
        out, self.i = [], self.i + 1
        while self.s[self.i] != quote:
            ch = self.s[self.i]
            if ch == "\\":
                esc = self.s[self.i + 1]
                width = {"x": 2, "u": 4, "U": 8}.get(esc)
                if width:
                    out.append(chr(int(self.s[self.i + 2:self.i + 2 + width], 16)))
                    self.i += 2 + width
                    continue
                out.append(_ION_ESCAPES[esc])
                self.i += 2
                continue
            out.append(ch)
            self.i += 1
        self.i += 1
        return "".join(out)

    def _bare(self) -> str:
        start = self.i
        while self.i < len(self.s) and (self.s[self.i].isalnum() or self.s[self.i] in "$_.+-"):
            self.i += 1
        return self.s[start:self.i]

    def _symbol(self) -> str:
        self._ws()
        return self._quoted("'") if self.s[self.i] == "'" else self._bare()

    def value(self) -> dict:
        self._ws()
        annotation = None
        mark = self.i
        if self.s[self.i] in "'$_" or self.s[self.i].isalpha():
            sym = self._symbol()
            if self.s.startswith("::", self.i):
                annotation, self.i = sym, self.i + 2
                self._ws()
            else:
                self.i = mark
        ch = self.s[self.i]
        if ch == "[":
            self.i += 1
            members = []
            self._ws()
            while self.s[self.i] != "]":
                members.append(self.value())
                self._ws()
                if self.s[self.i] == ",":
                    self.i += 1
                    self._ws()
            self.i += 1
            if annotation is None:
                return {"L": members}
            kind = _ION_SETS[annotation]
            inner = {"SS": "S", "NS": "N", "BS": "B"}[kind]
            assert all(list(m) == [inner] for m in members), (
                f"a {annotation} list holds {[list(m) for m in members]!r}"
            )
            return {kind: [m[inner] for m in members]}
        assert annotation is None, f"annotation {annotation!r} on a non-list value"
        if self.s.startswith("{{", self.i):
            end = self.s.index("}}", self.i)
            blob = "".join(self.s[self.i + 2:end].split())
            self.i = end + 2
            return {"B": base64.b64encode(base64.b64decode(blob)).decode()}
        if ch == "{":
            self.i += 1
            fields = {}
            self._ws()
            while self.s[self.i] != "}":
                name = self._quoted('"') if self.s[self.i] == '"' else self._symbol()
                self._ws()
                assert self.s[self.i] == ":", f"no ':' after field {name!r}"
                self.i += 1
                fields[name] = self.value()
                self._ws()
                if self.s[self.i] == ",":
                    self.i += 1
                    self._ws()
            self.i += 1
            return {"M": fields}
        if ch == '"':
            return {"S": self._quoted('"')}
        word = self._bare()
        if word in ("true", "false"):
            return {"BOOL": word == "true"}
        if word in ("null", "null.null"):
            return {"NULL": True}
        assert ("." in word or "d" in word.lower()) and "e" not in word.lower(), (
            f"the Ion number {word!r} is not a decimal"
        )
        return {"N": word.lower().replace("d", "e")}

    def line(self) -> dict:
        """One export line: the version marker, then a struct holding only Item."""
        assert self._symbol() == "$ion_1_0", f"no version marker at {self.s[:20]!r}"
        record = self.value()
        self._ws()
        assert self.i == len(self.s), f"text after the item: {self.s[self.i:][:40]!r}"
        assert list(record.get("M", {})) == ["Item"], f"an ION line holds {record!r}"
        return record["M"]["Item"]["M"]


def _budget_s(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(0.0, min(cap, left - 90))


def _wipe_bucket(ddb, s3, bucket: str, export_arns: list) -> None:
    """Deletes the bucket once no export is still writing into it."""
    deadline = time.monotonic() + 45
    for arn in export_arns:
        while ddb.describe_export(ExportArn=arn)["ExportDescription"]["ExportStatus"] == "IN_PROGRESS":
            if time.monotonic() >= deadline:
                raise AssertionError("an export is still writing; the bucket is left for later")
            time.sleep(2)
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 25}
    )


def _recovery_on(ddb, table: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ddb.update_continuous_backups(
                TableName=table,
                PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ContinuousBackupsUnavailableException":
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)
    while True:
        status = ddb.describe_continuous_backups(TableName=table)["ContinuousBackupsDescription"][
            "PointInTimeRecoveryDescription"]["PointInTimeRecoveryStatus"]
        if status == "ENABLED":
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"point-in-time recovery stayed {status!r}")
        time.sleep(2)


def _terminal(ddb, arns: list, budget_s: float) -> list:
    """DescribeExport for each export once none is IN_PROGRESS, polled with a backoff."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        descs = [ddb.describe_export(ExportArn=a)["ExportDescription"] for a in arns]
        if all(d["ExportStatus"] != "IN_PROGRESS" for d in descs):
            return descs
        if time.monotonic() >= deadline:
            raise AssertionError(f"exports still IN_PROGRESS after {budget_s:.0f}s: "
                                 f"{[d['ExportFormat'] for d in descs]!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _data_files(s3, bucket: str, summary: dict) -> list:
    body = s3.get_object(Bucket=bucket, Key=summary["manifestFilesS3Key"])["Body"].read().decode()
    return [json.loads(line) for line in body.splitlines() if line.strip()]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ExportFormat decides the data files: DYNAMODB_JSON writes .json.gz lines equal to the typed
    items for every attribute type, and ION writes .ion.gz lines that decode to the same items,
    numbers as decimals, binaries as blobs and sets as annotated lists.
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    exports: list = []

    bucket = ctx.unique_name("sim2real-xsvc-exportfmt-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _wipe_bucket(ddb, s3, bucket, exports))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    table = ctx.unique_name("sim2real-xsvc-exportfmt-")
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    _recovery_on(ddb, table, _budget_s(ctx, 180))

    for item in _ITEMS:
        ddb.put_item(TableName=table, Item=item)
    expected = sorted(_item_text(i) for i in _ITEMS)

    for fmt in ("DYNAMODB_JSON", "ION"):
        arn = ddb.export_table_to_point_in_time(
            TableArn=table_arn, S3Bucket=bucket, S3Prefix=fmt.lower(), ExportFormat=fmt,
        )["ExportDescription"]["ExportArn"]
        exports.append(arn)

    as_json, as_ion = _terminal(ddb, list(exports), _budget_s(ctx, _EXPORT_CAP_S))
    for desc, fmt in ((as_json, "DYNAMODB_JSON"), (as_ion, "ION")):
        assert (desc["ExportStatus"], desc["ExportFormat"]) == ("COMPLETED", fmt), (
            f"the {fmt} export ended {desc['ExportStatus']!r} as {desc['ExportFormat']!r}: "
            f"{desc.get('FailureCode')!r} {desc.get('FailureMessage')!r}"
        )

    json_summary = json.loads(
        s3.get_object(Bucket=bucket, Key=as_json["ExportManifest"])["Body"].read())
    ion_summary = json.loads(
        s3.get_object(Bucket=bucket, Key=as_ion["ExportManifest"])["Body"].read())
    formats = (json_summary.get("outputFormat"), ion_summary.get("outputFormat"))
    assert formats == ("DYNAMODB_JSON", "ION"), f"summary manifests record formats {formats!r}"
    counts = (json_summary.get("itemCount"), ion_summary.get("itemCount"))
    assert counts == (len(_ITEMS), len(_ITEMS)), (
        f"summary itemCounts {counts!r}, expected {len(_ITEMS)!r} for each format"
    )

    json_files = _data_files(s3, bucket, json_summary)
    assert json_files and all(f["dataFileS3Key"].endswith(".json.gz") for f in json_files), (
        f"DYNAMODB_JSON data file names: {[f['dataFileS3Key'][-12:] for f in json_files]!r}"
    )
    decoded = []
    for f in json_files:
        text = gzip.decompress(s3.get_object(Bucket=bucket, Key=f["dataFileS3Key"])["Body"].read())
        for line in text.decode().splitlines():
            if line.strip():
                record = json.loads(line)
                assert list(record) == ["Item"], f"a JSON line holds keys {list(record)!r}"
                decoded.append(_item_text(record["Item"]))
    assert sorted(decoded) == expected, (
        f"DYNAMODB_JSON lines differ from the items: {sorted(set(decoded) ^ set(expected))!r}"
    )

    ion_files = _data_files(s3, bucket, ion_summary)
    assert ion_files and all(f["dataFileS3Key"].endswith(".ion.gz") for f in ion_files), (
        f"ION data file names: {[f['dataFileS3Key'][-12:] for f in ion_files]!r}"
    )
    ion_lines = []
    for f in ion_files:
        text = gzip.decompress(s3.get_object(Bucket=bucket, Key=f["dataFileS3Key"])["Body"].read())
        ion_lines.extend(line for line in text.decode().splitlines() if line.strip())
    assert len(ion_lines) == len(_ITEMS), f"{len(ion_lines)!r} ION lines for {len(_ITEMS)!r} items"
    ion_decoded = sorted(_item_text(_IonText(line).line()) for line in ion_lines)
    assert ion_decoded == expected, (
        f"ION lines differ from the items: {sorted(set(ion_decoded) ^ set(expected))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
