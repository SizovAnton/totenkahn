import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers.columns import Columns, batches
from handlers.evidence import import_dump, canonical, verify_dataset, read_index
from handlers.evidence_selection import create_selection, matches_fields
from handlers.dump_analysis import analyze_dump, explain_row
from handlers.offline_acceptance import fixture_files


class ColumnTests(unittest.TestCase):
    def test_skip_json_numbers_in_field_traces(self):
        values = [0.125, -1.2e-30, 1.2e100, 10**60, [1.5, {"n": -0.75}]]
        rows = [(canonical({"a": {"original_value": n, "state": "number"}}),)
                for n in values]
        engine = Columns("auto")
        expected, actual = {}, {}
        Columns("python").field_states(rows, expected)
        engine.field_states(rows, actual)
        self.assertEqual(actual, expected)
        if engine.kernel:
            self.assertEqual(engine.native_rows, len(rows))
            for invalid in ("1.", "1.e2", "-.1", "1e+", "01"):
                raw = '{"a":{"original_value":' + invalid + ',"state":"number"}}'
                self.assertEqual(engine.scan([raw], ["a"]), bytes([255]))

    def test_missing_library(self):
        with patch("handlers.columns.load_kernel", side_effect=OSError("missing")):
            self.assertIsNone(Columns().kernel)
            with self.assertRaises(ValueError):
                Columns("native")
            self.assertIsNone(Columns("python").kernel)

    def test_stream_offsets_and_large_values(self):
        from io import StringIO
        from handlers.dump_readers import JsonStream

        events = [{"value": "ü" * i} for i in [3, 65000, 550000, 1, 7]]
        text = "  " + json.dumps(events, ensure_ascii=False)
        reader = JsonStream(StringIO(text))
        records = list(reader.array())
        self.assertEqual([r[0] for r in records], events)
        for value, raw, start in records:
            self.assertEqual(text[start : start + len(raw)], raw)
            self.assertEqual(json.loads(raw), value)
        self.assertEqual(reader.peek(), "")
        self.assertEqual(reader.offset, len(text))

    def test_auto_retries_after_unsupported_batches(self):
        def fallback(*args):
            for i in range(args[2]):
                args[-1][i] = 255
            return 0

        with patch("handlers.columns.load_kernel", return_value=fallback):
            for mode in ("auto", "native"):
                engine = Columns(mode)
                rows = [('{"a":{"state":"value"}}',)] * 128
                totals = {}
                for _ in range(5):
                    engine.field_states(rows, totals)
                self.assertEqual(totals["a"]["value"], 640)
                self.assertEqual(
                    engine.summary()["native_batches"], 2 if mode == "auto" else 5
                )
                self.assertEqual(engine.python_rows, 640)

    def test_limits(self):
        for limit in (-1, 0, 65, True):
            with self.assertRaises(ValueError):
                Columns(threads=limit)
        self.assertEqual(Columns(threads=1).limit, 1)
        self.assertEqual([len(x) for x in batches([("x",)] * 4097)], [4096, 1])

    def test_worker_failure(self):
        with patch("handlers.columns.load_kernel", return_value=lambda *a: -1):
            engine = Columns()
            self.assertIsNone(engine.scan(["{}"], ["a"]))
            self.assertIsNone(engine.kernel)
            with self.assertRaises(ValueError):
                Columns("native").scan(["{}"], ["a"])

    def test_mixed_columns(self):
        values = [
            None,
            True,
            17,
            "x",
            "x\\y",
            "ü",
            "x\0y",
            ["x"],
            {"state": "missing"},
            1.5,
            "",
            '"x"',
        ]
        rows = [
            (i, None, None, None, canonical({"host": v, "other": {"host": "x"}}))
            for i, v in enumerate(values)
        ] * 420
        rows.append((123, None, None, None, '{"other":{"host":"x"}}'))
        engine = Columns()
        for op, value in (
            ("equals", "x"),
            ("contains", "x"),
            ("text_equals", "17"),
            ("exists", False),
            ("contains", ""),
            ("equals", "x\0y"),
            ("equals", "ü"),
        ):
            filters = {"fields": [dict(op=op, path="/host", value=value)]}
            expected = [r for r in rows if matches_fields(json.loads(r[4]), filters)]
            self.assertEqual(
                list(engine.filter_rows(rows, filters, matches_fields)), expected
            )
        if engine.kernel:
            self.assertGreater(engine.native_rows, 0)
            self.assertGreater(engine.python_rows, 0)

    def test_windows_path_and_combined_filters(self):
        path = r'"C:\Program Files\demo.exe"'
        rows = [
            (i, None, None, None, canonical({"command_line": path, "host": str(i % 2)}))
            for i in range(5000)
        ]
        filters = {
            "fields": [
                dict(path="/command_line", op="contains", value=path),
                dict(path="/host", op="equals", value="1"),
            ]
        }
        engine = Columns(threads=1)
        self.assertEqual(
            list(engine.filter_rows(rows, filters, matches_fields)), rows[1::2]
        )
        if engine.kernel:
            self.assertEqual(engine.native_rows, len(rows))
            self.assertEqual(engine.workers, 1)

    def test_quality_mixed_schema(self):
        rows = [
            (
                canonical(
                    {"a": {"state": "value", "original_value": {"state": "missing"}}}
                ),
            ),
            ('{"a":{"state":"null"}}',),
            ('{"a":{"present":true}}',),
            ('{"b":{"state":"other"}}',),
        ] * 2200
        results = []
        for engine in (Columns("python"), Columns(threads=2)):
            totals = {}
            for batch in batches(rows):
                engine.field_states(batch, totals)
            results.append(totals)
        self.assertEqual(*results)
        self.assertEqual(results[1]["a"]["value"], 4400)

    def test_mixed_dump_parity_across_checkpoints(self):
        import gzip
        from contextlib import closing
        from hashlib import sha256

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            rows = [
                canonical(dict(host="хост", event_id=1, command_line="test", user=i % 4 + 0.5,
                               timestamp="2026-12-09T10:00:00Z"))
                for i in range(1003)
            ]
            rows[499] = '{"a":1,"a":2}'
            rows[500] = 'broken'
            rows[999] = 'null'
            rows[1001] = canonical({"host": "large", "field": "a" * 70000})
            data = ("\r\n\r\n".join(rows)).encode("utf-8-sig")
            (sources / "a.jsonl").write_bytes(data)
            (sources / "b.ndjson.gz").write_bytes(gzip.compress(data))
            baseline = None
            modes = ["python", "auto"] + (["native"] if Columns().kernel else [])
            for mode in modes:
                with self.subTest(mode=mode):
                    engine = Columns(mode)
                    output = root / mode
                    report = import_dump(ROOT, sources, output, profile="generic-v1", columns=engine)
                    self.assertEqual(report["status"], "partial")
                    self.assertEqual(report["counts"], dict(read=2006, accepted=2000, rejected=6))
                    self.assertEqual(verify_dataset(output)["status"], "passed")
                    self.assertEqual(engine.native_rows + engine.python_rows, 2000)
                    db, _ = read_index(output)
                    checksum = sha256()
                    with closing(db):
                        for query in ("SELECT * FROM events ORDER BY row_id",
                                      "SELECT * FROM issues ORDER BY rowid"):
                            for row in db.execute(query):
                                checksum.update(canonical(row).encode())
                    observed = (report["quality"], checksum.digest())
                    if baseline is None:
                        baseline = observed
                    self.assertEqual(observed, baseline)

    def test_decisions_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixtures = root / "fixtures"
            fixture_files(fixtures)
            dataset = root / "dump"
            original = import_dump(
                ROOT,
                fixtures / "events.jsonl",
                dataset,
                profile="generic-v1",
                columns=Columns("python"),
            )
            accelerated = import_dump(
                ROOT,
                fixtures / "events.jsonl",
                root / "second",
                profile="generic-v1",
                columns=Columns(),
            )
            self.assertEqual(original["quality"], accelerated["quality"])
            filters = {
                "fields": [dict(path="/host", op="equals", value="synthetic-host")]
            }
            results = []
            for mode in ["python", "auto"] + (["native"] if Columns().kernel else []):
                engine = Columns(mode)
                members = create_selection(
                    dataset, root / ("selection-" + mode), filters, engine
                )
                output = root / mode
                report = analyze_dump(
                    ROOT,
                    dataset,
                    output,
                    rule=fixtures / "baseline.yaml",
                    mapping_path=fixtures / "mapping.json",
                    filters=filters,
                    columns=engine,
                )
                results.append(
                    (
                        members["members_sha256"],
                        report["rules"][0]["counts"],
                        [explain_row(output, 1, i) for i in range(1, 4)],
                    )
                )
            for result in results[1:]:
                self.assertEqual(results[0], result)
            self.assertEqual(
                results[0][1], {"match": 1, "no_match": 1, "insufficient_data": 1}
            )


if __name__ == "__main__":
    unittest.main()
