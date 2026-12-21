from reporting.security import STATIC_POLICY
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
import json
import zlib
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from reporting import atomic_write
import xml.etree.ElementTree as ET
from html import escape
from uuid import uuid4
from typing import TypedDict
from handlers.host_guard import powershell
from handlers.workload import monitored_query
from handlers.component_inventory import utc_now
from handlers.dump_readers import DECODER, json_records, xml_records
from handlers.evidence_normalization import (
    mapped,
    windows_fields,
    decode_raw,
    field_state,
)
from handlers.tabular_input import (
    options as input_options,
    tabular_records,
    unpack_gzip,
)

FIELDS = (
    "timestamp",
    "host",
    "event_id",
    "native_record_id",
    "channel",
    "provider",
    "user",
    "process_id",
    "parent_process_id",
    "process_guid",
    "command_line",
)
PROFILES = {
    "generic-v1": {
        "schema_version": 1,
        "id": "generic-v1",
        "time_format": "iso8601",
        "mappings": {key: [key] for key in FIELDS},
    },
    "splunk-v1": {
        "schema_version": 1,
        "id": "splunk-v1",
        "time_format": "splunk",
        "mappings": {
            "timestamp": ["_time"],
            "host": ["host"],
            "event_id": ["EventCode"],
            "native_record_id": ["EventRecordID"],
            "channel": ["Channel"],
            "provider": ["SourceName"],
            "user": ["user"],
            "process_id": ["ProcessId"],
            "parent_process_id": ["ParentProcessId"],
            "process_guid": ["ProcessGuid"],
            "command_line": ["CommandLine"],
        },
    },
    "windows-xml-v1": {
        "schema_version": 1,
        "id": "windows-xml-v1",
        "time_format": "iso8601",
        "mappings": {
            **{key: [key] for key in FIELDS[:7]},
            "process_id": ["fields", "ProcessId"],
            "parent_process_id": ["fields", "ParentProcessId"],
            "process_guid": ["fields", "ProcessGuid"],
            "command_line": ["fields", "CommandLine"],
        },
    },
}

PROFILES["elastic-discover-v1"] = {
    "schema_version": 1,
    "id": "elastic-discover-v1",
    "time_format": "iso8601",
    "mappings": {
        "timestamp": ["fields", "@timestamp"],
        "host": ["fields", "host.name"],
        "event_id": ["fields", "event.id"],
        "native_record_id": ["_id"],
        "user": ["fields", "user.name"],
        "process_id": ["fields", "process.pid"],
        "parent_process_id": ["fields", "process.parent.pid"],
        "command_line": ["fields", "process.command_line"],
    },
}


for profile_id, raw_format in [
    ("splunk-raw-windows-v1", "windows_xml"),
    ("splunk-raw-json-v1", "generic_json"),
]:
    PROFILES[profile_id] = {
        **PROFILES["splunk-v1"],
        "id": profile_id,
        "raw_format": raw_format,
    }

SPLUNK_SOURCES = {
    "splunk-windows-security-v1": ("Security", "Microsoft-Windows-Security-Auditing", "4688"),
    "splunk-sysmon-v1": ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", "1"),
}
SECURITY_DISPLAY_NAME = "Microsoft Windows security auditing."
for profile_id in SPLUNK_SOURCES:
    aliases = {
        "channel": ["Channel", "LogName"],
        "native_record_id": ["EventRecordID", "RecordNumber"],
        "provider": ["SourceName", "ProviderName"],
    }
    if profile_id == "splunk-windows-security-v1":
        aliases.update(
            user=["Account_Name", "SubjectUserName", "user"],
            user_domain=["Account_Domain", "SubjectDomainName"],
            user_id=["Security_ID", "SubjectUserSid"],
            command_line=["Process_Command_Line", "CommandLine"],
            process_id=["New_Process_ID", "NewProcessId", "ProcessId"],
            parent_process_id=["Creator_Process_ID", "ParentProcessId"],
            image=["New_Process_Name", "NewProcessName", "Image"],
            parent_image=["Creator_Process_Name", "ParentImage"],
        )
    else:
        aliases.update(user=["User", "user"], parent_user=["ParentUser"],
                       image=["Image"], parent_image=["ParentImage"])
    PROFILES[profile_id] = {
        **PROFILES["splunk-v1"],
        "id": profile_id,
        "aliases": aliases,
        "mappings": {**PROFILES["splunk-v1"]["mappings"],
                     **{field: [names[0]] for field, names in aliases.items()}},
    }

# Keep the conversion in the profile snapshot so older imports replay unchanged.
PROFILES["splunk-windows-security-v1"]["provider_display_name"] = SECURITY_DISPLAY_NAME

IDENTITY_FIELDS = (
    "host_id",
    "host_domain",
    "user_id",
    "user_domain",
    "process_entity_id",
)
FIELDS = (*FIELDS, *IDENTITY_FIELDS)
PROFILES["generic-v2"] = {
    "schema_version": 1,
    "id": "generic-v2",
    "time_format": "iso8601",
    "mappings": {key: [key] for key in FIELDS},
}
PROFILES["elastic-discover-v2"] = {
    **PROFILES["elastic-discover-v1"],
    "id": "elastic-discover-v2",
    "mappings": {
        **PROFILES["elastic-discover-v1"]["mappings"],
        "host_id": ["fields", "host.id"],
        "host_domain": ["fields", "host.domain"],
        "user_id": ["fields", "user.id"],
        "user_domain": ["fields", "user.domain"],
        "process_entity_id": ["fields", "process.entity_id"],
    },
}

LEGACY_SCHEMA = """
PRAGMA user_version=1;
CREATE TABLE sources(file_id TEXT PRIMARY KEY, relative_path TEXT, original_path TEXT,
 sha256 TEXT, size INTEGER, format TEXT, profile_json TEXT, status TEXT, error TEXT);
CREATE TABLE events(row_id INTEGER PRIMARY KEY, event_id TEXT, file_id TEXT, ordinal INTEGER,
 time_utc TEXT, host TEXT, kind TEXT, channel TEXT, user TEXT, fingerprint TEXT,
 normalized TEXT, raw TEXT, locator TEXT, mapping TEXT, warnings TEXT);
CREATE INDEX events_time ON events(time_utc);
CREATE INDEX events_host ON events(host);
CREATE INDEX events_kind ON events(kind);
CREATE INDEX events_identity ON events(event_id);
CREATE INDEX events_fingerprint ON events(fingerprint);
CREATE TABLE issues(file_id TEXT, ordinal INTEGER, locator TEXT, reason TEXT);
"""


SCHEMA = """
PRAGMA user_version=2;
CREATE TABLE sources(file_id TEXT PRIMARY KEY, relative_path TEXT, original_path TEXT,
 sha256 TEXT, size INTEGER, format TEXT, profile_json TEXT, status TEXT, error TEXT);
CREATE TABLE event_rows(row_id INTEGER PRIMARY KEY, event_id TEXT, file_id TEXT, ordinal INTEGER,
 time_utc TEXT, host TEXT, kind TEXT, channel TEXT, user TEXT, fingerprint TEXT,
 normalized TEXT, raw TEXT, locator TEXT, mapping TEXT, warnings TEXT, payload_id INTEGER NOT NULL);
CREATE VIEW events AS
 SELECT e.row_id,e.event_id,e.file_id,e.ordinal,e.time_utc,e.host,e.kind,e.channel,
 e.user,e.fingerprint,p.normalized,p.raw,e.locator,p.mapping,p.warnings
 FROM event_rows e JOIN event_rows p ON p.row_id=e.payload_id;
CREATE INDEX events_time ON event_rows(time_utc);
CREATE INDEX events_host ON event_rows(host);
CREATE INDEX events_kind ON event_rows(kind);
CREATE INDEX events_fingerprint ON event_rows(fingerprint);
CREATE TABLE issues(file_id TEXT, ordinal INTEGER, locator TEXT, reason TEXT);
"""


_ENCODER = json.JSONEncoder(
    ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
)


def canonical(value):
    return _ENCODER.encode(value)


def digest(value):
    return sha256(value.encode("utf-8")).hexdigest()


def file_hash(path, workload=None):
    hasher = sha256()

    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
            if workload and stream.tell() >= 8 * 1024 * 1024:
                workload.check()

    return hasher.hexdigest()


def profile_for(value):
    if value in PROFILES:
        return PROFILES[value]

    profile = DECODER.decode(Path(value).read_text(encoding="utf-8-sig"))

    if (not isinstance(profile, dict)) or (
        set(profile) != {"schema_version", "id", "time_format", "mappings"}
    ):
        raise ValueError(
            "Profile requires schema_version, id, time_format and mappings"
        )

    if type(profile["schema_version"]) is not int or profile["schema_version"] != 1:
        raise ValueError("Unsupported profile schema")

    if not isinstance(profile["id"], str) or not profile["id"].strip():
        raise ValueError("Profile id must be a nonempty string")

    if profile["id"] in SPLUNK_SOURCES:
        raise ValueError("Reserved built-in Splunk profile ID")

    if profile["time_format"] not in {"iso8601", "unix_seconds"}:
        raise ValueError("Custom time_format must be iso8601 or unix_seconds")

    mappings = profile["mappings"]

    if not isinstance(mappings, dict) or not mappings or set(mappings) - set(FIELDS):
        raise ValueError("Unsupported mapping fields")

    if any(
        (
            (
                (not isinstance(path, list))
                or (not path)
                or any((not isinstance(k, str) or not k for k in path))
            )
            for path in mappings.values()
        ),
    ):
        raise ValueError("Mapping paths must be nonempty arrays of object keys")

    return profile


def parse_time(value, time_format="iso8601"):
    if value is None or value == "":
        return (None, "missing_timestamp")

    try:
        if (time_format == "unix_seconds") or (
            time_format == "splunk"
            and str(value).replace(".", "", 1).lstrip("-").isdigit()
        ):
            if isinstance(value, bool):
                raise ValueError("Boolean time")

            moment = datetime.fromtimestamp(float(value), tz=timezone.utc)
        else:
            moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))

        if moment.tzinfo is None:
            return (None, "unknown_timezone")

        return (
            moment.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            None,
        )
    except (ValueError, TypeError, OverflowError, OSError):
        return (None, "invalid_timestamp")


def splunk_field(record, names, prefix, field, profile):
    candidates = []
    for name in names:
        value, trace = mapped(record, [name], prefix)
        if not trace["present"] or value in (None, ""):
            continue
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
            trace.update(conversion="unwrap_singleton_array", state=field_state(True, value))
        if type(value) not in (int, str) or (isinstance(value, str) and ("\n" in value or "\r" in value)):
            trace["state"] = "conflict"
        elif (
            field == "provider"
            and profile["id"] == "splunk-windows-security-v1"
            and profile.get("provider_display_name") == SECURITY_DISPLAY_NAME
            and value == SECURITY_DISPLAY_NAME
        ):
            value = SPLUNK_SOURCES[profile["id"]][1]
            trace.update(conversion="windows_security_provider_display_name", canonical_value=value)
        elif field in ("process_id", "parent_process_id"):
            try:
                value = int(str(value), 16 if str(value).lower().startswith("0x") else 10)
                if not 0 <= value <= 4294967295:
                    raise ValueError
                trace["conversion"] = "pid_to_decimal_integer"
            except ValueError:
                trace["state"] = "conversion_error"
        candidates.append((value, trace))
    if not candidates:
        return mapped(record, [next((n for n in names if n in record), names[0])], prefix)
    value, trace = candidates[0]
    if len(candidates) > 1:
        trace["alternatives"] = [t for _, t in candidates[1:]]
        if any(str(v) != str(value) or t["state"] != "value" for v, t in candidates[1:]):
            trace["state"] = "conflict"
    return (None if trace["state"] in ("conflict", "conversion_error") else value), trace


def normalize(record, profile):
    if not isinstance(record, dict):
        raise ValueError("Event must be a JSON object")

    prefix = []

    if profile["id"].startswith("splunk") and "result" in record:
        if (
            record.get("preview") is True
            or str(record.get("preview", "")).lower() == "true"
        ):
            raise ValueError("Splunk preview row is not final evidence")

        record = record["result"]
        prefix = ["result"]

        if not isinstance(record, dict):
            raise ValueError("Splunk result must be an object")

    discover = profile["id"] in {"elastic-discover-v1", "elastic-discover-v2"}

    if discover and not isinstance(record.get("fields"), dict):
        raise ValueError(
            "Elastic Discover input requires a document with a fields object"
        )

    result, mapping, warnings = ({}, {}, [])

    for field, path in profile["mappings"].items():
        if profile["id"] in SPLUNK_SOURCES:
            names = profile["aliases"].get(field, path)
            value, trace = splunk_field(record, names, prefix, field, profile)
            if trace["state"] in ("conflict", "conversion_error"):
                result.setdefault("normalization_conflicts", []).append({"field": field, "mapping": trace})
                warnings.append("ambiguous_splunk_" + field)
        else:
            value, trace = mapped(record, path, prefix)

        if discover and path[0] == "fields" and trace["present"]:
            if isinstance(value, list) and len(value) == 1:
                value = value[0]
                trace = {
                    **trace,
                    "state": field_state(True, value),
                    "conversion": "unwrap_singleton_array",
                    "value_path": path + [0],
                }
            elif isinstance(value, list):
                trace = {
                    **trace,
                    "state": "multivalue" if value else "empty",
                    "conversion": "not_converted_ambiguous_array",
                }
                warnings.append("ambiguous_discover_" + field)
                value = None

            if isinstance(value, (dict, list, bool)):
                trace = {**trace, "state": "unsupported_type"}
                warnings.append("unsupported_discover_" + field)
                value = None

        result[field], mapping[field] = value, trace

        if isinstance(value, (dict, list)):
            warnings.append("non_scalar_" + field)

    if discover:
        result["source_metadata"] = {
            key: record[key] for key in ("_index", "_id", "_version") if key in record
        }
        result["source_metadata"]["discover_fields"] = {
            key: record["fields"][key]
            for key in (
                "event.dataset",
                "event.category",
                "event.type",
                "event.action",
                "agent.type",
                "agent.version",
                "host.os.type",
                "process.entity_id",
            )
            if key in record["fields"]
        }

    if profile["id"] == "windows-xml-v1":
        windows_fields(record, result, mapping, warnings)

    if profile["id"].startswith("splunk"):
        result["source_metadata"] = {
            key: record[key]
            for key in ("sourcetype", "source", "index")
            if key in record
        }

    if profile["id"] in SPLUNK_SOURCES:
        expected = SPLUNK_SOURCES[profile["id"]]
        actual = (result.get("channel"), result.get("provider"), str(result.get("event_id")))
        if actual == expected:
            result["source_profile"] = profile["id"]
        else:
            warnings.append("unconfirmed_splunk_source")
            if any(v not in (None, "", "None") and v != e for v, e in zip(actual, expected)):
                result.setdefault("normalization_conflicts", []).append({"field": "logsource", "observed": list(actual), "expected": list(expected)})

    if profile.get("raw_format"):
        decoded = decode_raw(record, profile["raw_format"])
        decoded_profile = (
            PROFILES["windows-xml-v1"]
            if profile["raw_format"] == "windows_xml"
            else PROFILES["generic-v1"]
        )
        inner, inner_mapping, inner_warnings = normalize(decoded, decoded_profile)
        result["decoded_raw"] = decoded
        conflicts = []

        for field, trace in inner_mapping.items():
            if not trace["present"]:
                continue

            inner_value = inner.get(field)
            outer = mapping.get(field, {"present": False})
            raw_trace = {
                **trace,
                "path": prefix + ["_raw"],
                "decoded_path": trace["path"],
                "decoder": profile["raw_format"],
            }

            if outer["present"]:
                left, right = result.get(field), inner_value
                equal = type(left) is type(right) and left == right

                if field == "timestamp":
                    left_time, left_issue = parse_time(left, "splunk")
                    right_time, right_issue = parse_time(
                        right, decoded_profile["time_format"]
                    )
                    equal = (
                        not left_issue and not right_issue and left_time == right_time
                    )
                elif (
                    field in {"process_id", "parent_process_id"}
                    and isinstance(left, (str, int))
                    and not isinstance(left, bool)
                ):
                    try:
                        equal = (
                            int(left, 16 if left.lower().startswith("0x") else 10)
                            == right
                            if isinstance(left, str)
                            else left == right
                        )
                    except ValueError:
                        equal = False
                elif (
                    field in {"event_id", "native_record_id"}
                    and isinstance(left, (str, int))
                    and not isinstance(left, bool)
                ):
                    equal = str(left) == str(right)

                if not equal:
                    conflicts.append(
                        {
                            "field": field,
                            "extracted": left,
                            "decoded": right,
                            "extracted_mapping": outer,
                            "decoded_mapping": raw_trace,
                        }
                    )
                    mapping[field] = {
                        **outer,
                        "state": "conflict",
                        "decoded_alternative": raw_trace,
                    }
                else:
                    mapping[field]["corroborated_by"] = raw_trace

                    if field in {"process_id", "parent_process_id"}:
                        result[field] = inner_value
                        mapping[field]["conversion"] = "pid_to_decimal_integer"
            else:
                result[field], mapping[field] = inner_value, raw_trace

        result["normalization_conflicts"] = conflicts

        if conflicts:
            warnings.append("extracted_raw_conflict")

        if profile["raw_format"] == "windows_xml":
            result["source_profile"] = inner["source_profile"]

        warnings.extend(item for item in inner_warnings if item.startswith("invalid_"))

    result["time_utc"], issue = parse_time(
        result.get("timestamp"), profile["time_format"]
    )

    if issue:
        warnings.append(issue)

    if not result.get("host"):
        warnings.append("missing_host")

    if not result.get("event_id"):
        warnings.append("missing_event_id")

    result["fields"] = record

    return (result, mapping, warnings)


def snapshot_file(source, target, progress=None, workload=None):
    before = source.stat()

    if source.is_symlink() or not source.is_file():
        raise ValueError("Only regular non-symlink source files are supported")

    hasher = sha256()
    size = 0

    with source.open("rb") as original, target.open("xb") as copied:
        while chunk := original.read(1024 * 1024):
            if workload:
                workload.check(force=size % (8 * 1024 * 1024) == 0)
            copied.write(chunk)
            hasher.update(chunk)
            size += len(chunk)

            if progress and size % (16 * 1024 * 1024) == 0:
                progress(f"Copied {size} bytes")

        copied.flush()
        os.fsync(copied.fileno())

    after = source.stat()

    if (before.st_size, before.st_mtime_ns, before.st_ino) != (
        after.st_size,
        after.st_mtime_ns,
        after.st_ino,
    ):
        raise ValueError("Source changed while copying; retained copy is not accepted")

    return (hasher.hexdigest(), size)


def evtx_export(project, original, derived, timeout):
    if sys.platform != "win32":
        raise ValueError(
            "EVTX decoding requires Windows; original retained for later import on Windows",
        )

    with derived.open("xb") as stream, derived.with_suffix(".stderr.txt").open(
        "xb"
    ) as errors:
        result = subprocess.run(
            [
                powershell(),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(project / "scripts/export_evtx.ps1"),
                "-InputPath",
                str(original),
            ],
            stdout=stream,
            stderr=errors,
            stdin=subprocess.DEVNULL,
            timeout=timeout,
        )

    return result.returncode


def database(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA page_size=16384")
    connection.execute("PRAGMA journal_mode=DELETE")
    connection.execute("PRAGMA synchronous=FULL")
    connection.executescript(SCHEMA)

    return connection


def scalar(value):
    return (
        str(value)
        if value is not None and (not isinstance(value, (dict, list)))
        else None
    )


def input_files(source):

    def fail(error):
        raise error

    for directory, folders, files in os.walk(source, onerror=fail, followlinks=False):
        folders.sort()

        for name in folders:
            path = Path(directory) / name

            if path.is_symlink():
                yield path

        for name in sorted(files):
            yield (Path(directory) / name)


def save_import_manifest(output, report):
    atomic_write.write_json(Path(output) / "manifest.json", report, newline=False)


from handlers.resource_budget import ResourceLimitError, positive_integer


_INSERT_EVENT = "INSERT INTO event_rows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"


def check_free_space(path, size, workload=None):
    reserve = workload.reserve if workload else 32 << 20
    remaining = shutil.disk_usage(path).free - size
    if remaining <= reserve:
        raise ResourceLimitError("minimum_free_disk_bytes", reserve, remaining)


class EventBatch:
    """Bound pending SQLite writes independently of the checkpoint interval."""

    def __init__(self, connection, workload, entry, counts, output=None):
        self.output = output
        self.entry = entry
        self.counts = counts
        self.connection = connection
        self.workload = workload
        self.pending = []
        self.size = 0

    def append(self, values):
        limit = min(2 << 20, self.workload.batch) if self.workload else 2 << 20
        size = sys.getsizeof(values) + sum(map(sys.getsizeof, values))
        if self.pending and self.size + size > limit:
            self.flush()
        if size > limit:
            self.write([values], size)
            return
        self.pending.append(values)
        self.size += size
        if len(self.pending) >= 500:
            self.flush()

    def flush(self):
        if self.pending:
            rows, self.pending = self.pending, []
            estimate, self.size = self.size, 0
            self.write(rows, estimate)

    def write(self, rows, estimate):
        # Only share identical serialized payloads within this bounded batch.
        # Occurrence identity, source ordinal and locator stay on each row.
        payloads = {}
        packed = []
        for number, row in enumerate(rows, self.counts["accepted"] + 1):
            payload = (row[9], row[10], row[12], row[13])
            owner = payloads.setdefault(payload, number)
            if owner != number:
                row = (*row[:9], None, None, row[11], None, None)
            packed.append((number, *row, owner))
        if self.output is not None:
            check_free_space(self.output, estimate, self.workload)
        # A failed executemany may leave a prefix of the batch in the transaction.
        before = self.connection.total_changes
        try:
            self.connection.executemany(_INSERT_EVENT, packed)
        finally:
            added = self.connection.total_changes - before
            self.entry["accepted"] += added
            self.counts["accepted"] += added

    close = flush


def encoded_event(row, profile, null_value):
    event, mapping, warnings = normalize(row["record"], profile)
    if "original_cells" in row:
        for trace in mapping.values():
            path = trace.get("path", [])
            if path and path[0] in row["original_cells"]:
                trace["original_cell"] = row["original_cells"][path[0]]
                if trace["original_cell"] == null_value:
                    trace["input_conversion"] = "explicit_tabular_null_token"

    return (
        event["time_utc"],
        scalar(event.get("host")),
        scalar(event.get("event_id")),
        scalar(event.get("channel")),
        scalar(event.get("user")),
        digest(canonical(event["fields"])),
        canonical(event),
        canonical(mapping),
        canonical(warnings) if warnings else "[]",
    )


def import_dump(
    project,
    source,
    output,
    *,
    profile=None,
    timeout=600,
    progress=None,
    reader_options=None,
    recovery=None,
    checkpoint=None,
    max_records=None,
    max_source_mib=None,
    columns=None,
):
    source, output = (Path(source).absolute(), Path(output).absolute())

    if not source.exists() or source.is_symlink():
        raise ValueError("Input must be an existing file or directory, not a symlink")

    if source.is_dir() and (output == source or source in output.parents):
        raise ValueError("Output must be outside the input directory")

    source, output = (source.resolve(), output.resolve())

    if source.is_dir() and (output == source or source in output.parents):
        raise ValueError("Output resolves inside the input directory")

    positive_integer(max_records, "max_records")
    positive_integer(max_source_mib, "max_source_mib")
    workload = columns.workload if columns else None
    if workload:
        workload.bind(output)
    source_bytes = 0
    reader_options = input_options(**(reader_options or {}))
    selected_profile = profile_for(profile) if profile else None
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "originals").mkdir()
    (output / "derived").mkdir()
    report = {
        "schema_version": 1,
        "dataset_id": str(uuid4()),
        "status": "importing",
        "created_at": utc_now(),
        "scope": "import_only_no_detection_or_live_execution",
        "source": str(source),
        "counts": {"read": 0, "accepted": 0, "rejected": 0},
        "files": [],
        "limitations": [
            "Imported data may not cover the full source environment.",
            "Hashes provide integrity checks, not an authenticated legal chain of custody.",
            "A missing mapped field is not proof that the source sensor never collected it.",
        ],
    }

    if recovery is not None:
        report["recovery"] = recovery
        report["limitations"].append(recovery["coverage"])

    connection = database(output / "index.sqlite")
    db_closed = False

    def save():
        save_import_manifest(output, report)

    try:
        save()
        candidates = input_files(source) if source.is_dir() else iter([source])

        for item in candidates:
            if item.is_file() and not item.is_symlink():
                source_bytes += item.stat().st_size
                if (
                    max_source_mib is not None
                    and source_bytes > max_source_mib * 1024**2
                ):
                    raise ResourceLimitError(
                        "source_bytes", max_source_mib * 1024**2, source_bytes
                    )
            if item.is_dir() and (not item.is_symlink()):
                continue

            relative = (
                item.relative_to(source).as_posix() if source.is_dir() else item.name
            )
            file_id = digest(relative)
            compressed = item.suffix.lower() == ".gz"
            kind = (
                (Path(item.stem).suffix if compressed else item.suffix)
                .lower()
                .lstrip(".")
            )
            destination = output / "originals" / file_id
            entry = {
                "file_id": file_id,
                "name": relative,
                "original_path": str(item),
                "stored": destination.relative_to(output).as_posix(),
                "status": "copying",
                "format": kind,
                "compression": "gzip" if compressed else None,
                "reader_options": reader_options,
                "read": 0,
                "accepted": 0,
                "rejected": 0,
            }
            report["files"].append(entry)
            save()

            if progress:
                progress(f"Importing: {relative}")

            ordinal = 0

            try:
                if workload:
                    workload.before_copy(item.stat().st_size)
                else:
                    check_free_space(output, item.stat().st_size)
                entry["sha256"], entry["size"] = snapshot_file(
                    item, destination, progress, workload
                )
                chosen = (
                    PROFILES["windows-xml-v1"]
                    if kind in {"xml", "evtx"}
                    else selected_profile
                )

                if kind not in {
                    "xml",
                    "evtx",
                    "json",
                    "jsonl",
                    "ndjson",
                    "csv",
                    "tsv",
                } or (
                    compressed and kind not in {"json", "jsonl", "ndjson", "csv", "tsv"}
                ):
                    raise ValueError(
                        "Unsupported extension; original copied but not indexed"
                    )

                if chosen is None:
                    raise ValueError(
                        "JSON/tabular input requires an explicit --profile generic-v1, splunk-v1, elastic-discover-v1 or profile file",
                    )

                entry["profile"] = chosen
                entry["profile_sha256"] = digest(canonical(chosen))
                entry["status"] = "reading"
                save()
                resumed = None
                if checkpoint is not None and recovery is not None:
                    from handlers.evidence_recovery import resume_prefix

                    resumed = resume_prefix(checkpoint, destination, entry, connection)
                    if resumed:
                        ordinal = resumed[1]
                        for counts in (entry, report["counts"]):
                            counts["accepted"] = counts["read"] = ordinal
                        recovery.update(method="verified_jsonl_checkpoint", reused_rows=ordinal)
                connection.execute(
                    "INSERT INTO sources VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        file_id,
                        relative,
                        str(item),
                        entry["sha256"],
                        entry["size"],
                        kind,
                        canonical(chosen),
                        "reading",
                        None,
                    ),
                )
                input_path = destination

                if compressed:
                    input_path = output / "derived" / (file_id + "." + kind)
                    expanded = unpack_gzip(
                        destination,
                        input_path,
                        reader_options["max_expanded_mib"] * 1024 * 1024,
                        progress,
                        workload,
                    )
                    entry["expanded"] = {
                        **expanded,
                        "stored": input_path.relative_to(output).as_posix(),
                    }

                exit_code = 0

                if resumed:
                    records = resumed[0]
                elif kind == "xml":
                    records = xml_records(destination)
                elif kind == "evtx":
                    derived = output / "derived" / (file_id + ".jsonl")
                    exit_code = evtx_export(
                        Path(project), destination, derived, timeout
                    )
                    records = json_records(derived, lines=True)
                elif kind in {"csv", "tsv"}:
                    records = tabular_records(input_path, kind, reader_options)
                else:
                    records = json_records(
                        input_path,
                        lines=kind in {"jsonl", "ndjson"},
                        splunk=chosen["id"].startswith("splunk"),
                    )

                # Cache only immutable serialized values. Row IDs and locators are always unique.
                cache = {}
                lines = kind in ("jsonl", "ndjson")
                batch = EventBatch(connection, workload, entry, report["counts"], output)
                with closing(records), closing(batch):
                    for ordinal, row in enumerate(records, ordinal + 1):
                        if workload:
                            workload.check()
                        if (
                            max_records is not None
                            and report["counts"]["read"] >= max_records
                        ):
                            raise ResourceLimitError(
                                "records", max_records, report["counts"]["read"] + 1
                            )
                        entry["read"] += 1
                        report["counts"]["read"] += 1

                        try:
                            if "error" in row:
                                raise ValueError(row["error"])

                            if kind == "evtx":
                                from handlers.dump_readers import xml_record

                                xml = row["record"]["xml"]
                                row["record"] = xml_record(ET.fromstring(xml))
                                row["raw"] = xml
                                row["locator"] = {"evtx_event": ordinal}

                            raw = row["raw"]
                            reusable = lines and len(raw) <= 1024 and (
                                not workload or workload.batch >= 1048576
                            )
                            values = cache.get(raw) if reusable else None
                            if values is None:
                                values = encoded_event(row, chosen, reader_options["null_value"])
                                if reusable and len(values[6]) + len(values[7]) <= 4096:
                                    if len(cache) == 16:
                                        cache.clear()
                                    cache[raw] = values

                            if compressed:
                                row["locator"] = {
                                    **row["locator"],
                                    "container": "gzip",
                                    "expanded_sha256": entry["expanded"]["sha256"],
                                }

                            stable_id = digest(entry["sha256"] + ":" + str(ordinal))
                            batch.append((
                                stable_id, file_id, ordinal, *values[:7], raw,
                                canonical(row["locator"]), values[7], values[8],
                            ))
                        except (ValueError, TypeError, KeyError) as exc:
                            entry["rejected"] += 1
                            report["counts"]["rejected"] += 1
                            connection.execute(
                                "INSERT INTO issues VALUES (?,?,?,?)",
                                (file_id, ordinal, canonical(row.get("locator")), str(exc)),
                            )

                        if ordinal % 500 == 0:
                            batch.flush()
                            connection.commit()
                            save()

                            if progress:
                                progress(f"{relative}: {ordinal} records read")

                if exit_code:
                    raise ValueError(
                        f"EVTX decoder exited {exit_code}; inspect retained derived stderr, coverage incomplete",
                    )

                if not entry["read"]:
                    raise ValueError("No event records found")

                if file_hash(destination, workload) != entry["sha256"]:
                    raise ValueError("Stored original changed during import")

                entry["status"] = "partial" if entry["rejected"] else "passed"
            except ResourceLimitError:
                entry.update(status="incomplete", error="Import resource limit reached")
                connection.execute(
                    "UPDATE sources SET status=?,error=? WHERE file_id=?",
                    (entry["status"], entry["error"], file_id),
                )
                raise
            except (
                OSError,
                ValueError,
                TypeError,
                RuntimeError,
                ET.ParseError,
                subprocess.SubprocessError,
                EOFError,
                zlib.error,
            ) as exc:
                entry.update(
                    status="error",
                    error=str(exc),
                    error_type=type(exc).__name__,
                    errno=getattr(exc, "errno", None),
                    winerror=getattr(exc, "winerror", None),
                )
                connection.execute(
                    "INSERT INTO issues VALUES (?,?,?,?)",
                    (file_id, ordinal, "{}", str(exc)),
                )

            connection.execute(
                "UPDATE sources SET status=?,error=? WHERE file_id=?",
                (entry["status"], entry.get("error"), file_id),
            )
            connection.commit()
            save()

        accepted = report["counts"]["accepted"]
        bad = any((f["status"] != "passed" for f in report["files"]))
        report["status"] = "error" if not accepted else "partial" if bad else "passed"
    except ResourceLimitError as exc:
        report.update(
            status="needs_verification",
            reason=str(exc),
            resource_limit={
                "resource": exc.resource,
                "limit": exc.limit,
                "observed": exc.observed,
            },
            coverage="incomplete",
        )
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        report["reason"] = (
            "Import interrupted; retained originals can be reindexed with dump recover into a new directory"
        )
    except Exception as exc:
        report.update(status="error", reason=str(exc))
    finally:
        try:
            connection.commit()
            try:
                if workload:
                    workload.check(force=True)
                if report["status"] == "interrupted":
                    report["coverage"] = "incomplete"
                    report["quality"] = {
                        "status": "incomplete",
                        "events": report["counts"]["accepted"],
                    }
                else:
                    with monitored_query(connection, workload):
                        report["quality"] = quality(connection, columns)
                if workload:
                    workload.check(force=True)
                connection.close()
                db_closed = True
                report["index_sha256"] = file_hash(output / "index.sqlite", workload)
                if workload:
                    workload.check(force=True)
            except KeyboardInterrupt:
                report.update(
                    status="interrupted",
                    coverage="incomplete",
                    reason=report.get("reason")
                    or "Import verification interrupted. Reindex retained originals with dump recover.",
                    quality={
                        "status": "incomplete",
                        "events": report["counts"]["accepted"],
                    },
                )
            except ResourceLimitError as exc:
                report.update(
                    status="needs_verification",
                    reason=str(exc),
                    coverage="incomplete",
                    quality={
                        "status": "incomplete",
                        "events": report["counts"]["accepted"],
                    },
                    resource_limit={
                        "resource": exc.resource,
                        "limit": exc.limit,
                        "observed": exc.observed,
                    },
                )
            if workload:
                report["resources"] = workload.summary()

            if (
                report["status"] == "passed"
                and report["quality"]["events_with_warnings"]
            ):
                report["status"] = "passed_with_warnings"

            if not db_closed:
                connection.close()
                db_closed = True
                if report["status"] == "interrupted":
                    try:
                        report["index_sha256"] = file_hash(
                            output / "index.sqlite", workload
                        )
                    except (KeyboardInterrupt, ResourceLimitError):
                        report["reason"] = (
                            "Index hashing interrupted. Reindex retained originals with dump recover."
                        )
            report["finished_at"] = utc_now()

            if recovery is not None and report["status"] == "passed":
                report["status"] = "passed_with_warnings"

            report["errors"] = [
                {
                    key: item.get(key)
                    for key in ("name", "error", "error_type", "errno", "winerror")
                }
                for item in report["files"]
                if item.get("error")
            ]
            if report["errors"] and not report.get("reason"):
                report["reason"] = "; ".join(
                    f"{item['name']}: {item['error']}" for item in report["errors"]
                )
            try:
                save()
            except OSError as exc:
                report.update(
                    status="error",
                    persistence_error=str(exc),
                    reason="Could not persist import manifest: " + str(exc),
                )
            write_import_report(output, report)
        finally:
            if not db_closed:
                connection.close()

    return report


def write_import_report(output, report):
    rows = "".join(
        (
            "<tr><td>"
            + escape(f["name"])
            + "</td><td>"
            + escape(f["status"])
            + "</td><td>"
            + str(f["accepted"])
            + "</td><td>"
            + str(f["rejected"])
            + "</td><td>"
            + escape(f.get("error", ""))
            + "</td></tr>"
            for f in report["files"]
        ),
    )
    html = '<!doctype html><html lang="en"><meta charset="utf-8">' + STATIC_POLICY + '<title>totenkahn evidence import</title>'
    html += "<h1>Evidence import: " + escape(report["status"]) + "</h1>"
    html += (
        "<p>Import quality only. No detection, threat or coverage certification.</p>"
    )
    if report.get("reason"):
        html += "<p>Reason: " + escape(report["reason"]) + "</p>"
    html += (
        "<pre>"
        + escape(json.dumps(report["quality"], indent=2, ensure_ascii=False))
        + "</pre>"
    )
    html += (
        "<p>Recovery: "
        + escape(json.dumps(report["recovery"], ensure_ascii=False))
        + "</p>"
        if report.get("recovery")
        else ""
    )
    html += (
        "<table><tr><th>File</th><th>Status</th><th>Accepted</th><th>Rejected</th><th>Reason</th></tr>"
        + rows
        + "</table>"
    )
    html += '<p>Original files and mapping snapshots are listed in <a href="manifest.json">manifest.json</a>.</p></html>'
    (output / "report.html").write_text(html, encoding="utf-8")


def quality(connection, columns=None):
    from handlers.columns import Columns, batches

    columns = columns or Columns()
    count = connection.execute("SELECT count(*) FROM events").fetchone()[0]
    times = connection.execute(
        "SELECT (SELECT min(time_utc) FROM events),(SELECT max(time_utc) FROM events)"
    ).fetchone()
    type_query = "SELECT kind,count(*) FROM events GROUP BY kind ORDER BY count(*) DESC LIMIT 100"
    if any(json.loads(row[0]).get("id") in ("elastic-discover-v1", "elastic-discover-v2")
           for row in connection.execute("SELECT profile_json FROM sources WHERE profile_json IS NOT NULL")):
        type_query = """
            WITH typed AS (
                SELECT CASE
                    WHEN json_type(normalized, '$.source_metadata.discover_fields') IS NULL THEN kind
                    WHEN json_type(normalized, '$.source_metadata.discover_fields."event.type"') = 'text'
                        THEN json_extract(normalized, '$.source_metadata.discover_fields."event.type"')
                    WHEN json_array_length(normalized, '$.source_metadata.discover_fields."event.type"') = 1
                        THEN json_extract(normalized, '$.source_metadata.discover_fields."event.type"[0]')
                    ELSE NULL END AS event_type FROM events
            )
            SELECT event_type,count(*) FROM typed GROUP BY event_type ORDER BY count(*) DESC LIMIT 100
        """
    duplicate = connection.execute(
        "SELECT coalesce(sum(n-1),0) FROM (SELECT count(*) n FROM events GROUP BY fingerprint HAVING count(*)>1)",
    ).fetchone()[0]
    warnings = 0
    categories = Counter()
    field_quality = {}

    for batch in batches(
        connection.execute("SELECT mapping,warnings FROM events"), columns.workload
    ):
        columns.field_states(batch, field_quality)
        for _, issues in batch:
            if issues != "[]":
                warnings += 1
                categories.update(json.loads(issues))

    return {
        "warning_counts": dict(categories),
        "field_states": {
            field: dict(states) for field, states in field_quality.items()
        },
        "events": count,
        "events_with_warnings": warnings,
        "possible_duplicate_occurrences": duplicate,
        "first_time_utc": times[0],
        "last_time_utc": times[1],
        "hosts": [
            list(row)
            for row in connection.execute(
                "SELECT host,count(*) FROM events GROUP BY host ORDER BY count(*) DESC LIMIT 100",
            )
        ],
        "event_types": [
            list(row)
            for row in connection.execute(
                type_query,
            )
        ],
        "summary_limit": 100,
        "duplicate_policy": "All occurrences retained; same content is not proof of same activity",
    }


def read_index(dataset):
    dataset = Path(dataset).resolve()
    from handlers.installation import plain_path
    manifest = DECODER.decode(plain_path(dataset / "manifest.json").read_text(encoding="utf-8"))

    if manifest.get("schema_version") != 1 or "index_sha256" not in manifest:
        raise ValueError("Dataset is incomplete or uses an unsupported schema")

    return open_index(dataset), manifest


def open_index(dataset):
    from handlers.installation import plain_path
    index = plain_path(dataset / "index.sqlite")

    if not index.is_file() or index.stat().st_nlink != 1 or index.is_symlink() or not index.resolve().is_relative_to(dataset):
        raise ValueError("Unsafe index path")

    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = index.with_name(index.name + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise ValueError("Unexpected SQLite sidecar")

    uri = index.as_uri() + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        if connection.execute("PRAGMA user_version").fetchone()[0] not in (1, 2):
            raise ValueError("Unsupported index version")
        validate_schema(connection)
    except BaseException:
        connection.close()
        raise

    return connection


def inspect_dataset(
    dataset,
    *,
    host=None,
    event_type=None,
    text=None,
    start=None,
    end=None,
    limit=50,
    after=0,
    row_id=None,
):
    if not 1 <= limit <= 500 or after < 0:
        raise ValueError("limit must be 1..500 and after must be nonnegative")

    connection, manifest = read_index(dataset)

    try:
        if start is not None and end is not None:
            start_time, start_issue = parse_time(start)
            end_time, end_issue = parse_time(end)

            if (
                start_issue
                or end_issue
                or (start_time is None)
                or (end_time is None)
                or (start_time > end_time)
            ):
                raise ValueError("Invalid time interval")

        filters = ["row_id > ?"]
        parameters: list[object] = [after]

        for column, value in [("host", host), ("kind", event_type), ("row_id", row_id)]:
            if value is not None:
                filters.append(column + " = ?")
                parameters.append(value)

        for operator, value in [(">=", start), ("<=", end)]:
            if value is not None:
                timestamp, issue = parse_time(value)

                if issue:
                    raise ValueError(
                        "Time filters require valid ISO-8601 timestamps with timezone"
                    )

                filters.append("time_utc " + operator + " ?")
                parameters.append(timestamp)

        if text is not None:
            filters.append("instr(lower(raw),lower(?)) > 0")
            parameters.append(text)

        cursor = connection.execute(
            "SELECT row_id,event_id,file_id,ordinal,normalized,locator,mapping,warnings,raw FROM events WHERE "
            + " AND ".join(filters)
            + " ORDER BY row_id LIMIT ?",
            [*parameters, limit + 1],
        )
        more = False
        items = []

        for number, row in enumerate(cursor):
            if number == limit:
                more = True
                break

            normalized = json.loads(row[4])
            item = {
                "row_id": row[0],
                "event_id": row[1],
                "file_id": row[2],
                "ordinal": row[3],
                "event": normalized,
                "locator": json.loads(row[5]),
                "mapping": json.loads(row[6]),
                "warnings": json.loads(row[7]),
            }

            if row_id is not None:
                item["raw"] = row[8]
                item["source"] = next(
                    (f for f in manifest["files"] if f["file_id"] == row[2])
                )
            else:
                normalized.pop("fields", None)
                truncated = []

                for key, value in list(normalized.items()):
                    if isinstance(value, (dict, list)) or (
                        isinstance(value, str) and len(value) > 1024
                    ):
                        normalized[key] = str(value)[:1024]
                        truncated.append(key)

                item["preview_only"] = True
                item["truncated_fields"] = truncated

            items.append(item)

        return {
            "status": "passed",
            "dataset_status": manifest["status"],
            "integrity": "not_checked_use_dump_verify",
            "items": items,
            "next_after": items[-1]["row_id"] if more else None,
            "query_limit": limit,
            "coverage": "Imported records only; missing timestamps excluded by time filters",
        }
    finally:
        connection.close()


def validate_schema(connection):
    from contextlib import closing

    query = "SELECT type,name,sql FROM sqlite_master ORDER BY type,name"
    with closing(sqlite3.connect(":memory:")) as reference:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        reference.executescript(LEGACY_SCHEMA if version == 1 else SCHEMA)
        if connection.execute(query).fetchall() != reference.execute(query).fetchall():
            raise ValueError("Unexpected evidence index schema")


def validate_payloads(connection):
    if connection.execute("PRAGMA user_version").fetchone()[0] == 2:
        invalid = connection.execute("""
            SELECT 1 FROM event_rows e LEFT JOIN event_rows p ON p.row_id=e.payload_id
            WHERE p.row_id IS NULL OR p.payload_id != p.row_id OR p.row_id > e.row_id
               OR (p.row_id != e.row_id AND (e.normalized IS NOT NULL OR e.raw IS NOT NULL
                   OR e.mapping IS NOT NULL OR e.warnings IS NOT NULL)) LIMIT 1
        """).fetchone()
        if invalid:
            raise ValueError("Invalid shared event payload")


def expected_line_events(dataset, sources, workload, connection):
    """Replay line-oriented originals in source order without buffering the dump."""
    issues = (
        row for row in connection.execute("SELECT file_id,ordinal,locator FROM issues ORDER BY rowid")
        if sources[row[0]]["format"] in ("jsonl", "ndjson")
    )
    for key, source in sources.items():
        if source["format"] not in ("jsonl", "ndjson"):
            continue
        expanded = source.get("expanded")
        path = dataset / (expanded or source)["stored"]
        ordinal = 0
        with closing(json_records(path, lines=True)) as records:
            for ordinal, row in enumerate(records, 1):
                if workload and ordinal % 256 == 0:
                    workload.check()
                try:
                    if "error" in row:
                        raise ValueError(row["error"])
                    values = encoded_event(row, source["profile"], None)
                except (ValueError, TypeError, KeyError):
                    if next(issues, None) != (key, ordinal, canonical(row["locator"])):
                        raise ValueError("Rejected line differs from retained source") from None
                    continue
                locator = row["locator"]
                if expanded:
                    locator = dict(locator, container="gzip", expanded_sha256=expanded["sha256"])
                identity = digest(source["sha256"] + ":" + str(ordinal))
                yield (identity, key, ordinal, *values[:7], row["raw"], canonical(locator), *values[7:])
        if ordinal != source["read"]:
            raise ValueError("Source record count differs from the manifest")
    if next(issues, None) is not None:
        raise ValueError("Unexpected rejected line")


def validate_index(connection, manifest, dataset, workload=None):
    from uuid import UUID

    if (
        type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != 1
        or str(UUID(manifest["dataset_id"])) != manifest["dataset_id"]
        or not isinstance(manifest["files"], list)
        or not manifest["files"]
    ):
        raise ValueError("Invalid dataset identity or empty file list")
    if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")

    sources = {}
    totals = dict(read=0, accepted=0, rejected=0)
    for item in manifest["files"]:
        key = item["file_id"]
        if (
            key in sources
            or key != digest(item["name"])
            or item["stored"] != "originals/" + key
            or type(item["size"]) is not int
            or item["size"] != (dataset / item["stored"]).stat().st_size
            or digest(canonical(item["profile"])) != item["profile_sha256"]
        ):
            raise ValueError("Source identity, size or profile mismatch")
        if item.get("compression") == "gzip":
            expanded = item["expanded"]
            if (
                expanded["stored"] != "derived/" + key + "." + item["format"]
                or (dataset / expanded["stored"]).stat().st_size != expanded["size"]
            ):
                raise ValueError("Invalid expanded source")
        elif item.get("compression") is not None or "expanded" in item:
            raise ValueError("Unexpected compression metadata")
        for field in totals:
            if type(item[field]) is not int or item[field] < 0:
                raise ValueError("Invalid source counts")
            totals[field] += item[field]
        if (
            item["read"] != item["accepted"] + item["rejected"]
            or not item["read"]
            or item["status"] != ("partial" if item["rejected"] else "passed")
            or item.get("error")
        ):
            raise ValueError("Inconsistent or unfinished source")
        sources[key] = item

    if (
        not totals["accepted"]
        or canonical(totals) != canonical(manifest["counts"])
        or type(manifest["quality"]["events"]) is not int
        or manifest["quality"]["events"] != totals["accepted"]
        or manifest["status"]
        not in (
            ("partial",) if totals["rejected"] else ("passed", "passed_with_warnings")
        )
    ):
        raise ValueError("Empty or inconsistent dataset totals")

    indexed = {}
    for key, *values in connection.execute("SELECT * FROM sources"):
        item = sources[key]
        if values != [
            item["name"],
            item["original_path"],
            item["sha256"],
            item["size"],
            item["format"],
            canonical(item["profile"]),
            item["status"],
            None,
        ]:
            raise ValueError("Source metadata mismatch")
        indexed[key] = item["sha256"]
    if indexed.keys() != sources.keys():
        raise ValueError("Missing indexed source")

    validate_payloads(connection)
    with closing(expected_line_events(dataset, sources, workload, connection)) as lines:
        validate_event_rows(connection, manifest, sources, indexed, totals, workload, lines)
        if next(lines, None) is not None:
            raise ValueError("Missing indexed source event")


def validate_event_rows(connection, manifest, sources, indexed, totals, workload, lines):
    accepted = Counter()
    rejected = Counter()
    previous = Counter()
    warned = 0
    for expected_id, row in enumerate(
        connection.execute("SELECT * FROM events ORDER BY row_id"), 1
    ):
        (
            row_id,
            identity,
            key,
            ordinal,
            stamp,
            host,
            kind,
            channel,
            user,
            fingerprint,
            normalized,
            raw,
            locator,
            mapping,
            warnings,
        ) = row
        if workload and expected_id % 256 == 0:
            workload.check()
        if sources[key]["format"] in ("jsonl", "ndjson"):
            if row_id != expected_id or row[1:] != next(lines, None):
                raise ValueError("Indexed line differs from retained event or provenance")
            accepted[key] += 1
            warned += int(warnings != "[]")
            continue
        event = DECODER.decode(normalized)
        warning_list = DECODER.decode(warnings)
        profile = sources[key]["profile"]
        fields = event["fields"]
        if profile["id"].startswith("splunk") and "result" in fields:
            fields = {"result": fields}
        expected, expected_mapping, expected_warnings = normalize(fields, profile)
        if (
            row_id != expected_id
            or event != expected
            or warning_list != expected_warnings
            or type(ordinal) is not int
            or not previous[key] < ordinal <= sources[key]["read"]
            or identity != digest(indexed[key] + ":" + str(ordinal))
            or not isinstance(event["fields"], dict)
            or fingerprint != digest(canonical(event["fields"]))
            or stamp != event["time_utc"]
            or (host, kind, channel, user)
            != tuple(
                scalar(event.get(f)) for f in ("host", "event_id", "channel", "user")
            )
            or not isinstance(raw, str)
            or not isinstance(DECODER.decode(locator), dict)
            or set(DECODER.decode(mapping).keys()) != set(expected_mapping)
            or not isinstance(warning_list, list)
        ):
            raise ValueError("Invalid event identity, fields or provenance")
        previous[key] = ordinal
        accepted[key] += 1
        warned += bool(warning_list)
    if warned != manifest["quality"]["events_with_warnings"] or (
        warned and manifest["status"] == "passed"
    ):
        raise ValueError("Warning count or status mismatch")
    if totals["rejected"]:
        duplicate = connection.execute("""SELECT 1 FROM (
            SELECT file_id,ordinal FROM events UNION ALL SELECT file_id,ordinal FROM issues
        ) GROUP BY file_id,ordinal HAVING count(*)>1 LIMIT 1""").fetchone()
        if duplicate:
            raise ValueError("Duplicate record ordinal")
    for key, ordinal, _, reason in connection.execute("SELECT * FROM issues"):
        if (
            type(ordinal) is not int
            or not 1 <= ordinal <= sources[key]["read"]
            or not reason
        ):
            raise ValueError("Invalid rejection record")
        rejected[key] += 1
    for key, item in sources.items():
        if accepted[key] != item["accepted"] or rejected[key] != item["rejected"]:
            raise ValueError("Source row counts differ from the manifest")


class IntegrityResult(TypedDict):
    status: str
    dataset_status: str
    events: int
    issues: list[dict[str, str]]
    scope: str


def verify_dataset(dataset, workload=None) -> IntegrityResult:
    try:
        return _verify_dataset(dataset, workload)
    except (
        OSError,
        sqlite3.Error,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as exc:
        return IntegrityResult(
            status="failed",
            dataset_status="unknown",
            events=0,
            issues=[dict(file="dataset", reason=f"Invalid evidence: {exc}")],
            scope="Local integrity check",
        )


def _verify_dataset(dataset, workload=None) -> IntegrityResult:
    dataset = Path(dataset).resolve()
    from handlers.installation import plain_path

    manifest = DECODER.decode(
        plain_path(dataset / "manifest.json").read_text(encoding="utf-8")
    )
    issues = []

    for entry in manifest["files"]:
        if "sha256" not in entry:
            issues.append(
                {"file": entry["name"], "reason": "No confirmed snapshot hash"}
            )
            continue

        stored = Path(entry["stored"])
        if stored.anchor or ".." in stored.parts or stored.parts[:1] != ("originals",):
            issues.append({"file": entry["name"], "reason": "Unsafe stored path"})
            continue
        path = plain_path(dataset / stored)

        if path.is_symlink() or not path.resolve().is_relative_to(dataset):
            issues.append({"file": entry["name"], "reason": "Unsafe stored path"})
            continue

        if not path.is_file() or file_hash(path, workload) != entry["sha256"]:
            issues.append(
                {"file": entry["name"], "reason": "Original missing or changed"}
            )

        if "expanded" in entry:
            relative = Path(entry["expanded"]["stored"])
            if (
                relative.anchor
                or ".." in relative.parts
                or relative.parts[:1] != ("derived",)
            ):
                issues.append({"file": entry["name"], "reason": "Unsafe expanded path"})
                continue
            expanded = plain_path(dataset / relative)

            if (
                expanded.is_symlink()
                or not expanded.resolve().is_relative_to(dataset)
                or not expanded.is_file()
                or file_hash(expanded, workload) != entry["expanded"]["sha256"]
            ):
                issues.append(
                    {
                        "file": entry["name"],
                        "reason": "Expanded gzip evidence missing or changed",
                    }
                )

    index = plain_path(dataset / "index.sqlite")

    if (
        index.is_symlink()
        or (not index.is_file())
        or (file_hash(index, workload) != manifest.get("index_sha256"))
    ):
        issues.append({"file": "index.sqlite", "reason": "Index missing or changed"})

    if not issues:
        from contextlib import closing

        connection, current = read_index(dataset)
        with closing(connection):
            if current != manifest:
                raise ValueError("Manifest changed during verification")
            with monitored_query(connection, workload):
                validate_index(connection, manifest, dataset, workload)

    return {
        "status": "failed" if issues else "passed",
        "events": 0 if issues else manifest["counts"]["accepted"],
        "dataset_status": manifest["status"],
        "issues": issues,
        "scope": "Integrity against local manifest; no authenticated custody or coverage claim",
    }


def list_issues(dataset, *, after=0, limit=50):
    if not 1 <= limit <= 500 or after < 0:
        raise ValueError("limit must be 1..500 and after nonnegative")

    connection, manifest = read_index(dataset)

    try:
        rows = connection.execute(
            "SELECT rowid,file_id,ordinal,locator,reason FROM issues WHERE rowid > ? ORDER BY rowid LIMIT ?",
            (after, limit + 1),
        ).fetchall()
        items = [
            {
                "issue_id": r[0],
                "file_id": r[1],
                "ordinal": r[2],
                "locator": json.loads(r[3]),
                "reason": r[4],
            }
            for r in rows[:limit]
        ]

        return {
            "status": "passed",
            "dataset_status": manifest["status"],
            "items": items,
            "next_after": items[-1]["issue_id"] if len(rows) > limit else None,
        }
    finally:
        connection.close()


def preview_source(source, *, profile=None, limit=5, reader_options=None):
    source = Path(source)

    if not 1 <= limit <= 20:
        raise ValueError("Preview limit must be 1..20")

    if source.is_symlink() or not source.is_file():
        raise ValueError("Preview requires one regular source file")

    reader_options = input_options(**(reader_options or {}))
    kind = source.suffix.lower().lstrip(".")
    chosen = (
        PROFILES["windows-xml-v1"]
        if kind == "xml"
        else profile_for(profile) if profile else None
    )

    if kind not in {"xml", "json", "jsonl", "ndjson", "csv", "tsv"}:
        raise ValueError(
            "Preview supports XML/JSON/JSONL/CSV/TSV; for gzip/EVTX use import then dump show"
        )

    if chosen is None:
        raise ValueError("JSON preview requires an explicit profile")

    records = (
        xml_records(source)
        if kind == "xml"
        else (
            tabular_records(source, kind, reader_options)
            if kind in {"csv", "tsv"}
            else json_records(
                source,
                lines=kind in {"jsonl", "ndjson"},
                splunk=chosen["id"].startswith("splunk"),
            )
        )
    )
    samples = []

    try:
        for row in records:
            try:
                if "error" in row:
                    raise ValueError(row["error"])

                event, mapping, warnings = normalize(row["record"], chosen)

                if "original_cells" in row:
                    for trace in mapping.values():
                        path = trace.get("path", [])

                        if path and path[0] in row["original_cells"]:
                            trace["original_cell"] = row["original_cells"][path[0]]

                            if trace["original_cell"] == reader_options["null_value"]:
                                trace["input_conversion"] = (
                                    "explicit_tabular_null_token"
                                )

                samples.append(
                    {
                        "status": "passed_with_warnings" if warnings else "passed",
                        "locator": row["locator"],
                        "event": event,
                        "mapping": mapping,
                        "warnings": warnings,
                    }
                )
            except (ValueError, TypeError, KeyError) as exc:
                samples.append(
                    {
                        "status": "error",
                        "locator": row.get("locator"),
                        "reason": str(exc),
                    }
                )

            if len(samples) >= limit:
                break
    finally:
        records.close()

    good = any(item["status"] in {"passed", "passed_with_warnings"} for item in samples)

    return {
        "status": (
            "passed_with_warnings"
            if good and any(item["status"] != "passed" for item in samples)
            else "passed" if good else "error"
        ),
        "source": str(source.resolve()),
        "profile": chosen,
        "reader_options": reader_options,
        "samples": samples,
        "sample_limit": limit,
        "scope": "Read-only sampled mapping preview; not full import, integrity or coverage verification",
    }
