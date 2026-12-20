import os
import subprocess

import pytest

from app.services import windows_collection as collection_module
from app.services.windows_collection import CollectionError, VBoxCollectionSettings, WindowsCollectionManager


def settings(tmp_path, enabled=True):
    return VBoxCollectionSettings(enabled, "CSX-WIN-SERVER2019", "Administrator", r"C:\CSX-Collector\scripts\export_windows_events.ps1", r"C:\CSX-Collector\backend\data\windows_events.json", tmp_path)


def manager(tmp_path, **kwargs):
    return WindowsCollectionManager(settings(tmp_path, **kwargs), lambda records: {"accepted": len(records), "rejected": 0, "duplicates": 0, "alerts_generated": 0, "incidents_created": 0, "status": "ingested"})


def install_vbox_stub(monkeypatch, collection, body=b'[{"event_id":"1","timestamp":"2026-01-01T00:00:00Z"}]', collector_return=0, copy_return=0, stderr=""):
    passwords = []
    commands = []
    metadata_calls = 0
    def command(args):
        commands.append(args)
        nonlocal metadata_calls
        if "--passwordfile" in args:
            passwords.append(args[args.index("--passwordfile") + 1])
        if args[1:2] == ["showvminfo"]:
            return subprocess.CompletedProcess(args, 0, 'VMState="running"', "")
        if "-Command" in args:
            executable_index = args.index("--exe")
            separator_index = args.index("--", executable_index)
            if args[executable_index + 1] != r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe":
                return subprocess.CompletedProcess(args, 1, "", "malformed executable argument")
            if args[separator_index + 1] != "-NoProfile":
                return subprocess.CompletedProcess(args, 1, "", "malformed application arguments")
            metadata_calls += 1
            timestamp = "2026-01-01T00:00:00.0000000Z" if metadata_calls == 1 else "2026-01-01T00:00:01.0000000Z"
            return subprocess.CompletedProcess(args, 0, f'{{"exists":true,"size":{len(body)},"last_write_time_utc":"{timestamp}"}}', "")
        if "copyfrom" in args:
            if copy_return == 0:
                with open(args[-1], "wb") as output:
                    output.write(body)
            return subprocess.CompletedProcess(args, copy_return, "", stderr)
        if "-File" in args:
            executable_index = args.index("--exe")
            separator_index = args.index("--", executable_index)
            if args[executable_index + 1] != r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" or args[separator_index + 1] != "-NoProfile":
                return subprocess.CompletedProcess(args, 1, "", "malformed collector arguments")
        return subprocess.CompletedProcess(args, collector_return, "", stderr)
    monkeypatch.setattr(collection, "_command", command)
    collection._test_commands = commands
    return passwords


def run(collection):
    collection._jobs["job"] = {"job_id": "job", "stage": "queued", "status": "running"}
    collection._active = True
    collection._run("job", "Administrator", "do-not-expose")
    return collection.status("job")


def test_successful_snapshot_ingests_and_cleans_credential_file(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    passwords = install_vbox_stub(monkeypatch, collection)
    job = run(collection)
    assert job["status"] == "completed"
    assert job["summary"]["accepted"] == 1
    assert job["diagnostics"]["collector"]["guest_control_exit_code"] == 0
    assert job["diagnostics"]["guest_output_after"]["stdout"]
    assert job["copied_file"] == {"fresh": True, "size": len(b'[{"event_id":"1","timestamp":"2026-01-01T00:00:00Z"}]'), "valid_json": True}
    guest_commands = [args for args in collection._test_commands if args[1:4] == ["guestcontrol", "CSX-WIN-SERVER2019", "run"]]
    assert len(guest_commands) == 3  # before metadata, collector, after metadata
    assert all("--wait-exit" not in args for args in guest_commands)
    assert all("--wait-stdout" in args and "--wait-stderr" in args for args in guest_commands)
    assert all("--timeout=180000" in args for args in guest_commands)
    expected_args = [
        ["-NoProfile", "-NonInteractive", "-Command", guest_commands[0][guest_commands[0].index("--") + 4]],
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", r"C:\CSX-Collector\scripts\export_windows_events.ps1"],
        ["-NoProfile", "-NonInteractive", "-Command", guest_commands[2][guest_commands[2].index("--") + 4]],
    ]
    for args, expected in zip(guest_commands, expected_args):
        exe_index = args.index("--exe")
        separator_index = args.index("--", exe_index)
        assert args[exe_index + 1] == r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        assert args[separator_index + 1:] == expected
        assert args[separator_index + 1] != args[exe_index + 1]
    assert all(not os.path.exists(path) for path in passwords)
    assert "do-not-expose" not in str(job)


def test_vm_unavailable_is_sanitized(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    monkeypatch.setattr(collection, "_command", lambda args: subprocess.CompletedProcess(args, 1, "", "VM missing"))
    assert run(collection)["error"] == "The configured Windows VM is unavailable."


def test_guest_authentication_failure_is_sanitized(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection, collector_return=1, stderr="authentication failed for do-not-expose")
    job = run(collection)
    assert job["error"] == "Windows guest authentication failed."
    assert "do-not-expose" not in str(job)


def test_unsupported_vbox_option_is_not_misclassified_as_authentication(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection, collector_return=1, stderr="VBoxManage: error: Unknown option: --wait-exit")
    job = run(collection)
    assert job["error"] == "VirtualBox command compatibility error."
    assert "authentication" not in job["error"].lower()


def test_invalid_json_and_missing_output_are_rejected(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection, body=b"not json")
    assert run(collection)["error"] == "The collector output is not valid JSON."
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection, copy_return=1)
    assert run(collection)["error"] == "The collector output file is missing or could not be copied from Windows."


def test_timeout_and_stale_output_are_rejected(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    monkeypatch.setattr(collection, "_command", lambda args: (_ for _ in ()).throw(CollectionError("VirtualBox guest operation timed out.")))
    assert run(collection)["error"] == "VirtualBox guest operation timed out."
    collection = manager(tmp_path)
    def stale(args):
        if args[1:2] == ["showvminfo"]: return subprocess.CompletedProcess(args, 0, 'VMState="running"', "")
        if "-Command" in args:
            return subprocess.CompletedProcess(args, 0, '{"exists":true,"size":2,"last_write_time_utc":"2026-01-01T00:00:00.0000000Z"}', "")
        if "copyfrom" in args:
            open(args[-1], "wb").write(b"[]")
        return subprocess.CompletedProcess(args, 0, "", "")
    monkeypatch.setattr(collection, "_command", stale)
    job = run(collection)
    assert job["error"] == "The collector output file is stale."
    assert "copy" not in job["diagnostics"]


def test_disabled_and_concurrent_runs_are_refused(tmp_path):
    disabled = manager(tmp_path, enabled=False)
    with pytest.raises(CollectionError, match="disabled"):
        disabled.start("Administrator", "password")
    collection = manager(tmp_path)
    collection._active = True
    with pytest.raises(CollectionError, match="already running"):
        collection.start("Administrator", "password")


def test_ingestion_failure_is_sanitized_and_duplicate_summary_is_preserved(tmp_path, monkeypatch):
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection)
    collection.ingest_records = lambda records: {"accepted": 0, "rejected": 0, "duplicates": len(records), "alerts_generated": 0, "incidents_created": 0, "status": "ingested"}
    assert run(collection)["summary"]["duplicates"] == 1
    collection = manager(tmp_path)
    install_vbox_stub(monkeypatch, collection)
    collection.ingest_records = lambda records: (_ for _ in ()).throw(RuntimeError("database password do-not-expose"))
    job = run(collection)
    assert job["error"] == "Telemetry ingestion failed."
    assert "do-not-expose" not in str(job)


def test_provider_selection_and_native_collection_uses_no_vbox(tmp_path, monkeypatch):
    native_settings = VBoxCollectionSettings(False, "vm", "Administrator", "script", "output", tmp_path, mode="native")
    collection = WindowsCollectionManager(native_settings, lambda records: {"accepted": len(records), "rejected": 0, "duplicates": 0, "alerts_generated": 0, "incidents_created": 0, "status": "ingested"})
    monkeypatch.setattr(collection_module.NativeWindowsCollector, "_is_windows", staticmethod(lambda: True))
    assert native_settings.selected_mode == "native"
    collection.native.collect = lambda: {"records": [{"event_id": "1", "timestamp": "2026-01-01T00:00:00Z"}], "channel_counts": {"System": 1}, "warnings": [], "diagnostics": {}, "elevated": False}
    monkeypatch.setattr(collection, "_run_virtualbox", lambda *_: pytest.fail("VBoxManage must not run in native mode"))
    run(collection)
    job = collection.status("job")
    assert job["status"] == "completed"
    assert job["channel_counts"] == {"System": 1}


def test_auto_mode_selects_vbox_on_linux_and_disabled_mode_refuses(tmp_path, monkeypatch):
    monkeypatch.setattr(collection_module.os, "name", "posix")
    assert settings(tmp_path, enabled=True).selected_mode == "virtualbox"
    disabled = WindowsCollectionManager(VBoxCollectionSettings(False, "vm", "Administrator", "script", "output", tmp_path, mode="disabled"), lambda _: {})
    with pytest.raises(CollectionError, match="disabled"):
        disabled.start("", "")


def test_native_collector_validates_output_and_timeout(tmp_path, monkeypatch):
    native = collection_module.NativeWindowsCollector(VBoxCollectionSettings(False, "vm", "Administrator", "script", "output", tmp_path, mode="native"))
    native.script = tmp_path / "export_windows_events.ps1"
    native.script.write_text("# fixture")
    monkeypatch.setattr(collection_module.NativeWindowsCollector, "_is_windows", staticmethod(lambda: True))
    monkeypatch.setattr(collection_module.Path, "is_file", lambda _: True)
    def powershell(args, **_):
        output = __import__("pathlib").Path(args[-1])
        output.write_text('[{"event_id":"1","timestamp":"2026-01-01T00:00:00Z"}]')
        return subprocess.CompletedProcess(args, 0, "  System : 1 events\n", "")
    monkeypatch.setattr(collection_module.subprocess, "run", powershell)
    result = native.collect()
    assert result["channel_counts"] == {"System": 1}
    monkeypatch.setattr(collection_module.subprocess, "run", lambda *args, **kwargs: (_ for _ in ()).throw(subprocess.TimeoutExpired("powershell", 1)))
    with pytest.raises(CollectionError, match="timed out"):
        native.collect()
