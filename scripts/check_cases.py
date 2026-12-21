import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from handlers import case_store, file_operations as files
from handlers.case_store import (
    create_case,
    load_case,
    add_dataset,
    add_note,
    verify_case,
    export_case,
    case_lock,
    set_state,
)
from handlers.case_timeline import build_timeline
from handlers.evidence import import_dump, file_hash
from handlers.evidence_selection import create_selection


class CaseTests(unittest.TestCase):

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="totenkahn-case-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.case = self.root / "case"
        create_case(self.case, "Synthetic investigation")
        self.dataset = self.root / "dataset"
        self.source = self.root / "events.jsonl"
        self.events = [
            self.event("2026-11-18T11:00:00Z", "later"),
            self.event("2026-11-18T10:00:00Z", "earlier"),
        ]

    def event(self, timestamp, command):
        return {
            "timestamp": timestamp,
            "host": "host-a",
            "event_id": "process",
            "command_line": command,
            "process_id": "123",
            "user": "analyst",
        }

    def attach(self, events=None, **kwargs):
        self.source.write_text(
            "\n".join(
                (json.dumps(e) for e in (events if events is not None else self.events))
            ),
        )
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")

        return add_dataset(self.case, self.dataset, **kwargs)

    def timeline(self, **kwargs):
        output = self.root / (
            "timeline-" + str(len(list(self.root.glob("timeline-*"))))
        )
        report = build_timeline(self.case, output, **kwargs)
        rows = (
            [
                json.loads(line)
                for line in (output / "events.jsonl").read_text().splitlines()
            ]
            if (output / "events.jsonl").exists()
            else []
        )

        return (report, rows, output)

    @staticmethod
    def denied(code=5):
        error = PermissionError(13, "simulated lock")
        setattr(error, "winerror", code)
        return error

    def test_publication_retry_single_commit(self):
        rename = files._rename_new
        calls = []

        def locked(source, destination):
            calls.append(source)
            if len(calls) <= 3:
                raise self.denied((5, 32, 33)[len(calls) - 1])
            rename(source, destination)

        with patch.object(files, "_rename_new", side_effect=locked), patch("time.sleep") as wait:
            self.attach()
        self.assertEqual(wait.call_count, 3)
        self.assertEqual(len(set(calls)), 1)
        self.assertEqual(verify_case(self.case)["events"], 2)
        self.assertEqual(len(load_case(self.case)["history"]), 2)

    def test_publication_denied_preserves_original(self):
        original = (self.case / "case.json").read_bytes()
        with patch.object(files, "_rename_new", side_effect=self.denied()) as move, patch("time.sleep"):
            with self.assertRaises(PermissionError) as caught:
                self.attach()
        self.assertEqual(move.call_count, 7)
        detail = getattr(caught.exception, "file_operation")
        self.assertEqual((detail["winerror"], detail["attempts"]), (5, 7))
        self.assertEqual((self.case / "case.json").read_bytes(), original)
        self.assertEqual(list(self.case.glob(".pending-*")), [])
        self.assertTrue((self.dataset / "manifest.json").is_file())

    def test_publication_collision_between_attempts(self):
        rename = files._rename_new
        paths = []

        def collide(source, destination):
            if not paths:
                destination.mkdir()
                paths.append(destination / "foreign")
                paths[0].write_bytes(b"keep")
                raise self.denied()
            rename(source, destination)

        with patch.object(files, "_rename_new", side_effect=collide), patch("time.sleep"):
            with self.assertRaises(OSError):
                self.attach()
        self.assertEqual(paths[0].read_bytes(), b"keep")
        self.assertEqual(load_case(self.case)["attachments"], [])

    def test_publication_empty_destination_survives(self):
        source, target = self.root / "source", self.root / "target"
        source.mkdir()
        target.mkdir()
        original = files.identity(target)
        with self.assertRaises(OSError):
            files.publish_directory(source, target, files.identity(source))
        self.assertTrue(source.is_dir())
        self.assertEqual(files.identity(target), original)

    def test_publication_changed_owner_during_rollback(self):
        def replace(root, value, action, entry):
            folder = root / entry["directory"]
            folder.rename(self.root / "moved")
            folder.mkdir()
            (folder / "other").write_bytes(b"keep")
            raise OSError("manifest failed")

        with patch.object(case_store, "save_case", side_effect=replace):
            with self.assertRaisesRegex(OSError, "manifest failed") as caught:
                self.attach()
        self.assertIn("Refusing", getattr(caught.exception, "rollback_error"))
        self.assertEqual(next(self.case.glob("evidence/*/other")).read_bytes(), b"keep")
        self.assertEqual(load_case(self.case)["attachments"], [])

    def test_publication_error_after_commit(self):
        save = case_store.save_case

        def interrupted(*args):
            save(*args)
            raise KeyboardInterrupt

        with patch.object(case_store, "save_case", side_effect=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                self.attach()
        self.assertEqual(verify_case(self.case)["events"], 2)

    def test_publication_abrupt_exit_before_manifest(self):
        self.source.write_text(json.dumps(self.events[0]))
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")
        before = (self.case / "case.json").read_bytes()
        script = (
            "import os,sys; from handlers import case_store as c; "
            "c.save_case=lambda *args: os._exit(47); c.add_dataset(*sys.argv[1:])"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.case), str(self.dataset)],
            cwd=ROOT, timeout=30, capture_output=True,
        )
        self.assertEqual(result.returncode, 47, result.stderr)
        self.assertEqual((self.case / "case.json").read_bytes(), before)
        self.assertTrue((self.case / ".case.lock").exists())
        self.assertTrue(verify_case(self.case)["limitations"][0]["unregistered_directories"])
        self.assertTrue(next(self.case.glob("evidence/*/dataset/manifest.json")).is_file())

    def test_publication_manifest_denied_rollback(self):
        replace = files.os.replace
        manifest = self.case.resolve() / "case.json"
        before = manifest.read_bytes()

        def locked(source, target):
            if target == manifest:
                raise self.denied()
            replace(source, target)

        with patch.object(files.os, "replace", side_effect=locked), patch("time.sleep"):
            with self.assertRaises(PermissionError):
                self.attach()
        self.assertEqual((self.case / "case.json").read_bytes(), before)
        self.assertFalse(list((self.case / "evidence").iterdir()))

    def test_summary_retains_timeline_records(self):
        self.attach()
        _, full, _ = self.timeline()
        report, rows, out = self.timeline(report_level="summary")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(rows, full)
        self.assertEqual(len(rows), 2)
        self.assertFalse(list(out.glob("events-*.html")))

    def test_create_refuses_overwrite_and_empty_title(self):
        with self.assertRaises(FileExistsError):
            create_case(self.case, "overwrite")

        with self.assertRaises(ValueError):
            create_case(self.root / "empty", "")

        self.assertEqual(load_case(self.case)["history"][0]["action"], "created")

    def test_attach_is_self_contained_and_keeps_originals_unchanged(self):
        attachment = self.attach()
        original_hash = file_hash(self.dataset / "index.sqlite")
        self.assertEqual(verify_case(self.case)["events"], 2)
        self.assertEqual(original_hash, file_hash(self.dataset / "index.sqlite"))
        shutil.rmtree(self.dataset)
        self.source.unlink()
        self.assertEqual(verify_case(self.case)["status"], "passed")
        self.assertEqual(attachment["count"], 2)

    def test_saved_selection_controls_membership(self):
        self.source.write_text("\n".join((json.dumps(e) for e in self.events)))
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")
        selection = self.root / "selection"
        create_selection(self.dataset, selection, {"rows": [2]})
        attachment = add_dataset(self.case, self.dataset, selection)
        report, rows, _ = self.timeline()
        self.assertEqual(report["events"], 1)
        self.assertEqual(rows[0]["row_id"], 2)

        with self.assertRaisesRegex(ValueError, "outside"):
            add_note(self.case, "bad", "analyst", attachment["id"], 1)

    def test_duplicate_attachment_rejected(self):
        self.attach()

        with self.assertRaisesRegex(ValueError, "already attached"):
            add_dataset(self.case, self.dataset)

        self.assertEqual(len(load_case(self.case)["attachments"]), 1)
        self.assertFalse(list(self.case.glob(".pending-*")))

    def test_case_and_event_notes_separated_from_observations(self):
        attachment = self.attach()
        note = add_note(
            self.case, "Working hypothesis", "Engineer", attachment["id"], 2, ["review"]
        )
        add_note(self.case, "Case note", "Engineer")
        report, rows, _ = self.timeline()
        self.assertEqual(report["events"], 2)
        self.assertEqual(rows[0]["notes"][0]["id"], note["id"])
        self.assertEqual(rows[1]["notes"], [])
        self.assertEqual(len(load_case(self.case)["history"]), 4)
        self.assertEqual(note["kind"], "analyst_annotation_not_observed_event")

    def test_invalid_note_target(self):
        with self.assertRaises(ValueError):
            add_note(self.case, "note", "author", "missing", 1)

        with self.assertRaises(ValueError):
            add_note(self.case, "note", "author", row=1)

        with self.assertRaises(ValueError):
            add_note(self.case, "", "author")

    def test_timeline_sorts_utc_not_input_order(self):
        self.attach()
        report, rows, _ = self.timeline()
        self.assertEqual(report["status"], "passed")
        self.assertEqual([r["row_id"] for r in rows], [2, 1])
        self.assertEqual(rows[0]["locator"], {"line": 2})
        self.assertEqual(rows[0]["source"]["ordinal"], 2)

    def test_multi_dataset_duplicates_retained_and_ties_stable(self):
        self.attach()
        other = self.root / "other"
        import_dump(ROOT, self.source, other, profile="generic-v1")
        add_dataset(self.case, other)
        report, rows, _ = self.timeline()
        self.assertEqual(report["events"], 4)
        self.assertEqual(len({r["event_id"] for r in rows}), 2)
        self.assertEqual(len({(r["attachment"], r["row_id"]) for r in rows}), 4)
        self.assertLessEqual(rows[0]["attachment"], rows[1]["attachment"])

    def test_unknown_time_kept_separately(self):
        self.attach([self.event(None, "unknown"), self.events[0]])
        report, rows, _ = self.timeline()
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(report["unknown_time"], 1)
        self.assertEqual(rows[-1]["time_status"], "unknown")
        self.assertIsNone(rows[-1]["time_utc"])

    def test_filters_and_unknown_exclusion_explicit(self):
        self.attach([self.event(None, "unknown"), *self.events])
        report, rows, _ = self.timeline(
            filters={
                "start": "2026-11-18T10:30:00Z",
                "host": "host-a",
                "user": "analyst",
                "process_id": "123",
            },
        )
        self.assertEqual(report["events"], 1)
        self.assertEqual(report["excluded"], 2)
        self.assertEqual(rows[0]["event"]["command_line"], "later")

        with self.assertRaises(ValueError):
            self.timeline(filters={"start": "2026-11-18"})

    def test_empty_case_not_successful_analysis(self):
        report, rows, _ = self.timeline()
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(rows, [])

    def test_manifest_tamper_detected(self):
        path = self.case / "case.json"
        value = json.loads(path.read_text())
        value["title"] = "changed"
        path.write_text(json.dumps(value))

        with self.assertRaisesRegex(ValueError, "manifest changed"):
            verify_case(self.case)

    def test_original_tamper_detected(self):
        attachment = self.attach()
        dataset = self.case / attachment["directory"] / "dataset"
        manifest = json.loads((dataset / "manifest.json").read_text())
        (dataset / manifest["files"][0]["stored"]).write_text("tampered")

        with self.assertRaises(ValueError):
            verify_case(self.case)

    def test_lock_prevents_second_writer(self):
        with case_lock(self.case):
            with self.assertRaisesRegex(ValueError, "busy"):
                add_note(self.case, "note", "author")

        self.assertFalse((self.case / ".case.lock").exists())

    def test_failed_copy_does_not_register_evidence(self):
        self.source.write_text(json.dumps(self.events[0]))
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")

        with patch(
            "handlers.case_store.copy_checked", side_effect=OSError("disk full")
        ):
            with self.assertRaises(OSError):
                add_dataset(self.case, self.dataset)

        self.assertEqual(load_case(self.case)["attachments"], [])
        self.assertFalse(list(self.case.glob(".pending-*")))
        self.assertFalse((self.case / ".case.lock").exists())

    def test_export_relocation_and_verify(self):
        self.attach()
        add_note(self.case, "reviewed", "analyst")
        archive = self.root / "export.zip"
        self.assertEqual(export_case(self.case, archive)["status"], "passed")
        moved = self.root / "moved"

        with ZipFile(archive) as zipfile:
            zipfile.extractall(moved)

        shutil.rmtree(self.case)
        shutil.rmtree(self.dataset)
        self.assertEqual(verify_case(moved)["events"], 2)
        self.assertEqual(len(load_case(moved)["notes"]), 1)

        with self.assertRaises(FileExistsError):
            export_case(moved, archive)

    def test_html_escape_and_pagination(self):
        self.attach(
            [self.event("2026-11-18T10:00:00Z", "<script>alert(1)</script>")] * 101
        )
        report, _, output = self.timeline()
        self.assertEqual(len(report["pages"]), 2)
        html = (output / "events-0001.html").read_text()
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_publication_failure_does_not_leave_registered_or_orphan_evidence(self):
        self.source.write_text(json.dumps(self.events[0]))
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")

        with patch(
            "handlers.case_store.save_case", side_effect=OSError("publication failed")
        ):
            with self.assertRaises(OSError):
                add_dataset(self.case, self.dataset)

        self.assertEqual(load_case(self.case)["attachments"], [])
        self.assertEqual(list((self.case / "evidence").glob("*")), [])

    def test_note_accepts_unique_label(self):
        attachment = self.attach(label="workstation")
        note = add_note(self.case, "reviewed row", "analyst", "workstation", 1)
        self.assertEqual(note["attachment"], attachment["id"])

    def test_partial_dataset_preserves_limitation(self):
        self.source.write_text(json.dumps(self.events[0]) + """
invalid""")
        import_dump(ROOT, self.source, self.dataset, profile="generic-v1")
        add_dataset(self.case, self.dataset)
        report, rows, _ = self.timeline()
        self.assertEqual(report["status"], "needs_verification")
        self.assertEqual(len(rows), 1)
        self.assertEqual(report["limitations"][0]["dataset_status"], "partial")

    def test_output_cannot_be_nested_in_case(self):
        with self.assertRaises(ValueError):
            build_timeline(self.case, self.case / "report")

        with self.assertRaises(ValueError):
            export_case(self.case, self.case / "export.zip")

        # Simulate Windows expanding a short parent name even for a new file.
        alias = self.root / "CASE~1"
        export = alias / "new" / "export.zip"
        resolve = Path.resolve

        def expand(path, *args, **kwargs):
            if path.is_relative_to(alias):
                path = self.case / path.relative_to(alias)
            return resolve(path, *args, **kwargs)

        with patch.object(Path, "resolve", expand):
            with self.assertRaisesRegex(ValueError, "outside the case"):
                export_case(self.case, export)
        self.assertFalse(alias.exists())

    def test_close_reopen_and_readonly_timeline(self):
        self.attach()
        set_state(self.case, "closed", "analyst", "Review completed")

        with self.assertRaisesRegex(ValueError, "closed"):
            add_note(self.case, "late edit", "analyst")

        report, _, _ = self.timeline()
        self.assertEqual(report["status"], "passed")
        set_state(self.case, "open", "analyst", "New evidence received")
        add_note(self.case, "follow-up", "analyst")
        self.assertEqual(load_case(self.case)["state"], "open")

    def test_cli_without_bootstrap(self):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ROOT / "main.py"),
                "case",
                "show",
                str(self.case),
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout)["case"]["title"], "Synthetic investigation"
        )


if __name__ == "__main__":
    unittest.main()
