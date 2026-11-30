"""test-transformer-more-than-20-processors-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-transformer-more-than-20-processors-rejected"
GROUP = "transformers"
SERVICES = ["logs"]

_MAX_PROCESSORS = 20
_SAMPLE = json.dumps({
    "name": "  Jane Doe  ", "level": "Warn", "region": "west", "count": "42",
    "path": "a/b", "drop": "x", "old": "v", "when": "2024-01-02 03:04:05", "pet": "cat",
    "kv1": "a=1", "kv2": "b=2", "row1": "x,y", "row2": "p,q", "row3": "m,n",
    "req1": "GET 200", "req2": "PUT 404", "req3": "DEL 500",
})

# Each mutating processor type may appear once; parsers that read a named source may repeat.
_MUTATORS = [
    {"addKeys": {"entries": [{"key": "added", "value": "yes"}]}},
    {"copyValue": {"entries": [{"source": "old", "target": "old_copy"}]}},
    {"deleteKeys": {"withKeys": ["drop"]}},
    {"lowerCaseString": {"withKeys": ["level"]}},
    {"upperCaseString": {"withKeys": ["region"]}},
    {"trimString": {"withKeys": ["name"]}},
    {"dateTimeConverter": {
        "source": "when", "target": "when_iso", "matchPatterns": ["yyyy-MM-dd HH:mm:ss"],
    }},
    {"renameKeys": {"entries": [{"key": "old", "renameTo": "renamed"}]}},
    {"substituteString": {"entries": [{"source": "pet", "from": "cat", "to": "dog"}]}},
    {"typeConverter": {"entries": [{"key": "count", "type": "integer"}]}},
    {"splitString": {"entries": [{"source": "path", "delimiter": "/"}]}},
]
_PARSERS = [
    {"parseKeyValue": {"source": "kv1", "destination": "kv1_parsed"}},
    {"parseKeyValue": {"source": "kv2", "destination": "kv2_parsed"}},
    {"csv": {"source": "row1", "columns": ["c1", "c2"]}},
    {"csv": {"source": "row2", "columns": ["c3", "c4"]}},
    {"csv": {"source": "row3", "columns": ["c5", "c6"]}},
    {"grok": {"source": "req1", "match": "%{WORD:verb1} %{NUMBER:code1}"}},
    {"grok": {"source": "req2", "match": "%{WORD:verb2} %{NUMBER:code2}"}},
    {"grok": {"source": "req3", "match": "%{WORD:verb3} %{NUMBER:code3}"}},
]


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A transformer of exactly 20 processors applies every step to the sample event, and one of
    21 processors is refused with InvalidParameterException.
    """
    logs = ctx.client("logs")

    at_limit = [{"parseJSON": {}}] + _MUTATORS + _PARSERS
    assert len(at_limit) == _MAX_PROCESSORS
    result = logs.test_transformer(transformerConfig=at_limit, logEventMessages=[_SAMPLE])
    records = result["transformedLogs"]
    assert len(records) == 1, f"one sample event produced {len(records)} records: {records!r}"
    assert records[0]["eventMessage"] == _SAMPLE, (
        f"the record carries {records[0]['eventMessage']!r} as its input, expected the sample"
    )
    shaped = json.loads(records[0]["transformedEventMessage"])
    expected = dict(json.loads(_SAMPLE))
    del expected["drop"], expected["old"]
    expected.update({
        "name": "Jane Doe", "level": "warn", "region": "WEST", "count": 42,
        "path": ["a", "b"], "pet": "dog", "added": "yes", "old_copy": "v", "renamed": "v",
        "when_iso": "2024-01-02T03:04:05.000Z",
        "kv1_parsed": {"a": "1"}, "kv2_parsed": {"b": "2"},
        "c1": "x", "c2": "y", "c3": "p", "c4": "q", "c5": "m", "c6": "n",
        "verb1": "GET", "code1": "200", "verb2": "PUT", "code2": "404",
        "verb3": "DEL", "code3": "500",
    })
    assert shaped == expected, f"the 20-processor pipeline produced {shaped!r}"

    over_limit = at_limit + [{"grok": {"source": "req1", "match": "%{WORD:verb4} %{NUMBER:code4}"}}]
    assert len(over_limit) == _MAX_PROCESSORS + 1
    code, message = _refused(
        lambda: logs.test_transformer(transformerConfig=over_limit, logEventMessages=[_SAMPLE])
    )
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'transformerConfig' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_PROCESSORS}",
    ), f"a 21-processor transformer was answered {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
