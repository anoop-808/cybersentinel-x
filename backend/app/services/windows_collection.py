"""Configured VirtualBox Windows snapshot collection (no guest secrets are retained)."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import uuid
from typing import Any, Callable


class CollectionError(RuntimeError):
    """An error safe to return to the UI."""


@dataclass(frozen=True)
class VBoxCollectionSettings:
    enabled: bool
    vm_name: str
    username: str
    collector_script: str
    output_file: str
    collection_dir: Path
    mode: str = "auto"
    vboxmanage: str = "VBoxManage"
    timeout_seconds: int = 180

    @classmethod
    def from_env(cls) -> "VBoxCollectionSettings":
        return cls(
            enabled=os.environ.get("CSX_ENABLE_VBOX_COLLECTION", "false").lower() == "true",
            vm_name=os.environ.get("CSX_VBOX_VM_NAME", "CSX-WIN-SERVER2019"),
            username=os.environ.get("CSX_VBOX_USERNAME", "Administrator"),
            collector_script=os.environ.get("CSX_VBOX_COLLECTOR_SCRIPT", r"C:\CSX-Collector\scripts\export_windows_events.ps1"),
            output_file=os.environ.get("CSX_VBOX_OUTPUT_FILE", r"C:\CSX-Collector\backend\data\windows_events.json"),
            collection_dir=Path(os.environ.get("CSX_COLLECTION_DIR", "/tmp/csx-live/collections")),
            mode=os.environ.get("CSX_WINDOWS_COLLECTION_MODE", "auto").lower(),
            vboxmanage=os.environ.get("CSX_VBOX_MANAGE", "VBoxManage"),
            timeout_seconds=int(os.environ.get("CSX_VBOX_TIMEOUT_SECONDS", "180")),
        )

    @property
    def selected_mode(self) -> str:
        if self.mode not in {"auto", "native", "virtualbox", "disabled"}:
            return "disabled"
        if self.mode == "auto":
            return "native" if os.name == "nt" else "virtualbox" if self.enabled else "disabled"
        return self.mode


class NativeWindowsCollector:
    """Runs the bundled bounded snapshot collector on the backend's Windows host."""

    def __init__(self, settings: VBoxCollectionSettings):
        self.settings = settings
        self.script = Path(__file__).resolve().parents[3] / "scripts" / "export_windows_events.ps1"

    @staticmethod
    def _is_windows() -> bool:
        return os.name == "nt"

    @staticmethod
    def is_elevated() -> bool:
        if not NativeWindowsCollector._is_windows():
            return False
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    @staticmethod
    def _safe_output(value: str | None) -> str:
        return (value or "").strip()[:1000]

    @staticmethod
    def _channel_counts(stdout: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for line in stdout.splitlines():
            if " : " in line and line.rstrip().endswith(" events"):
                channel, count = line.rsplit(" : ", 1)
                try:
                    counts[channel.strip()] = int(count.removesuffix(" events").strip())
                except ValueError:
                    pass
        return counts

    @staticmethod
    def _warnings(stdout: str) -> list[str]:
        return [line.strip()[2:] for line in stdout.splitlines() if line.strip().startswith("- ")]

    def collect(self) -> dict[str, Any]:
        if not self._is_windows():
            raise CollectionError("Native Windows collection is available only when the backend runs on Windows.")
        if not self.script.is_file():
            raise CollectionError("The bundled Windows collector script is missing.")
        powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if not powershell.is_file():
            raise CollectionError("Windows PowerShell 5.1 was not found.")
        elevated = self.is_elevated()
        warnings = [] if elevated else ["Backend is not running as Administrator; protected Windows channels such as Security may be unavailable."]
        try:
            with tempfile.TemporaryDirectory(prefix="csx-native-") as directory:
                output = Path(directory) / "windows_events.json"
                started = datetime.now(timezone.utc).timestamp()
                result = subprocess.run(
                    [str(powershell), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(self.script), "-OutputPath", str(output)],
                    capture_output=True, text=True, timeout=self.settings.timeout_seconds, check=False,
                )
                diagnostics = {"collector": {"exit_code": result.returncode, "stdout": self._safe_output(result.stdout), "stderr": self._safe_output(result.stderr)}}
                if result.returncode:
                    raise CollectionError("The native Windows collector script failed.")
                if not output.is_file() or output.stat().st_size == 0 or output.stat().st_mtime < started - 1:
                    raise CollectionError("The native collector output file is missing or stale.")
                try:
                    records = json.loads(output.read_text(encoding="utf-8-sig"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CollectionError("The native collector output is not valid JSON.") from exc
                if not isinstance(records, list):
                    raise CollectionError("The native collector output has an unexpected JSON format.")
                return {"records": records, "channel_counts": self._channel_counts(result.stdout), "warnings": warnings + self._warnings(result.stdout), "diagnostics": diagnostics, "elevated": elevated}
        except subprocess.TimeoutExpired as exc:
            raise CollectionError("Native Windows collection timed out.") from exc


class VirtualBoxWindowsCollector:
    """Provider marker for the existing Guest Control implementation."""

    name = "virtualbox"


class WindowsCollectionManager:
    """One in-memory job at a time; a password exists only in the worker stack."""

    def __init__(self, settings: VBoxCollectionSettings, ingest_records: Callable[[list[dict[str, Any]]], dict[str, Any]]):
        self.settings = settings
        self.ingest_records = ingest_records
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._active = False
        self.native = NativeWindowsCollector(settings)
        self.virtualbox = VirtualBoxWindowsCollector()

    def info(self) -> dict[str, Any]:
        mode = self.settings.selected_mode
        available = mode == "native" and os.name == "nt" or mode == "virtualbox" and self.settings.enabled
        reason = "" if available else "Native collection requires a Windows backend." if mode == "native" else "Enable CSX_ENABLE_VBOX_COLLECTION=true on Linux, or use native mode on Windows."
        return {
            "enabled": available, "mode": mode, "provider": "Native Windows" if mode == "native" else "VirtualBox Guest Control" if mode == "virtualbox" else "Disabled",
            "source": "This Windows Computer" if mode == "native" else "Configured VirtualBox VM" if mode == "virtualbox" else "",
            "requires_credentials": mode == "virtualbox", "vm_name": self.settings.vm_name if mode == "virtualbox" else "",
            "username": self.settings.username if mode == "virtualbox" else "", "elevated": self.native.is_elevated() if mode == "native" else None,
            "unavailable_reason": reason,
        }

    def start(self, username: str, password: str) -> str:
        mode = self.settings.selected_mode
        if mode == "disabled":
            raise CollectionError("Windows collection is disabled by server configuration.")
        if mode == "native" and os.name != "nt":
            raise CollectionError("Native Windows collection requires the backend to run on Windows.")
        if mode == "virtualbox":
            if not self.settings.enabled:
                raise CollectionError("Windows VM collection is disabled by server configuration.")
            if not password:
                raise CollectionError("A Windows guest password is required.")
            if username != self.settings.username:
                raise CollectionError("The supplied Windows username is not allowed for this collector.")
        with self._lock:
            if self._active:
                raise CollectionError("A Windows collection is already running for this VM.")
            self._active = True
            job_id = uuid.uuid4().hex
            self._jobs[job_id] = {"job_id": job_id, "stage": "queued", "status": "running", "started_at": self._now()}
        threading.Thread(target=self._run, args=(job_id, username, password), daemon=True).start()
        return job_id

    def status(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def _set(self, job_id: str, **values: Any) -> None:
        with self._lock:
            self._jobs[job_id].update(values)

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _command(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(args, capture_output=True, text=True, timeout=self.settings.timeout_seconds, check=False)
        except FileNotFoundError as exc:
            raise CollectionError("VirtualBox VBoxManage is not available on this host.") from exc
        except subprocess.TimeoutExpired as exc:
            raise CollectionError("VirtualBox guest operation timed out.") from exc

    @staticmethod
    def _safe_output(value: str | None, password: str) -> str:
        return (value or "").replace(password, "[redacted]").strip()[:1000]

    def _diagnostic(self, job_id: str, name: str, result: subprocess.CompletedProcess[str], password: str) -> None:
        with self._lock:
            diagnostics = self._jobs[job_id].setdefault("diagnostics", {})
            diagnostics[name] = {
                "guest_control_exit_code": result.returncode,
                "stdout": self._safe_output(result.stdout, password),
                "stderr": self._safe_output(result.stderr, password),
            }

    def _require_success(self, result: subprocess.CompletedProcess[str], failure: str) -> None:
        if result.returncode:
            output = (result.stderr or result.stdout or "").lower()
            if "unknown option" in output or "invalid option" in output or "unrecognized option" in output:
                raise CollectionError("VirtualBox command compatibility error.")
            if "authentication" in output or "invalid password" in output or "logon failure" in output:
                raise CollectionError("Windows guest authentication failed.")
            raise CollectionError(failure)

    def _check_vm(self) -> None:
        result = self._command([self.settings.vboxmanage, "showvminfo", self.settings.vm_name, "--machinereadable"])
        self._require_success(result, "The configured Windows VM is unavailable.")
        if 'VMState="running"' not in result.stdout:
            raise CollectionError("The configured Windows VM is not running.")

    def _guest_args(self, password_file: str, executable: str, arguments: list[str]) -> list[str]:
        return [self.settings.vboxmanage, "guestcontrol", self.settings.vm_name, "run", "--username", self.settings.username,
                "--passwordfile", password_file, f"--timeout={self.settings.timeout_seconds * 1000}", "--wait-stdout", "--wait-stderr", "--exe", executable, "--", *arguments]

    def _guest_output_metadata(self, job_id: str, password_file: str, powershell: str, password: str, name: str) -> dict[str, Any]:
        output_path = self.settings.output_file.replace("'", "''")
        script = (
            f"$p='{output_path}'; if (Test-Path -LiteralPath $p) {{ $i=Get-Item -LiteralPath $p; "
            "[pscustomobject]@{exists=$true;size=[int64]$i.Length;last_write_time_utc=$i.LastWriteTimeUtc.ToString('o')} "
            "| ConvertTo-Json -Compress } else { '{\"exists\":false}' }"
        )
        result = self._command(self._guest_args(password_file, powershell, ["-NoProfile", "-NonInteractive", "-Command", script]))
        self._diagnostic(job_id, name, result, password)
        self._require_success(result, "Unable to inspect the Windows collector output file.")
        try:
            metadata = json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError) as exc:
            raise CollectionError("Unable to read Windows collector output metadata.") from exc
        if not isinstance(metadata, dict) or not isinstance(metadata.get("exists"), bool):
            raise CollectionError("Windows collector output metadata is invalid.")
        return metadata

    def _run(self, job_id: str, username: str, password: str) -> None:
        if self.settings.selected_mode == "native":
            self._run_native(job_id)
        else:
            self._run_virtualbox(job_id, username, password)

    def _run_native(self, job_id: str) -> None:
        try:
            self._set(job_id, stage="collecting")
            result = self.native.collect()
            self._set(job_id, diagnostics=result["diagnostics"], channel_counts=result["channel_counts"], warnings=result["warnings"], elevated=result["elevated"])
            self._set(job_id, stage="validating")
            self._set(job_id, stage="ingesting")
            summary = self.ingest_records(result["records"])
            self._set(job_id, stage="completed", status="completed", completed_at=self._now(), collected=len(result["records"]), summary=summary)
        except CollectionError as exc:
            self._set(job_id, stage="failed", status="failed", error=str(exc), completed_at=self._now())
        except Exception:
            self._set(job_id, stage="failed", status="failed", error="Telemetry ingestion failed.", completed_at=self._now())
        finally:
            with self._lock:
                self._active = False

    def _run_virtualbox(self, job_id: str, username: str, password: str) -> None:
        credential_path = ""
        try:
            self._set(job_id, stage="checking_vm")
            self._check_vm()
            fd, credential_path = tempfile.mkstemp(prefix="csx-vbox-", text=True)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as credential_file:
                credential_file.write(password)
            self._set(job_id, stage="collecting")
            powershell = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            before = self._guest_output_metadata(job_id, credential_path, powershell, password, "guest_output_before")
            result = self._command(self._guest_args(credential_path, powershell, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", self.settings.collector_script]))
            self._diagnostic(job_id, "collector", result, password)
            self._require_success(result, "The Windows collector script failed. Check that the configured script exists.")
            after = self._guest_output_metadata(job_id, credential_path, powershell, password, "guest_output_after")
            if not after.get("exists") or not isinstance(after.get("size"), int) or after["size"] <= 0:
                raise CollectionError("The collector output file is missing or empty.")
            if before.get("exists") and before.get("last_write_time_utc") == after.get("last_write_time_utc"):
                raise CollectionError("The collector output file is stale.")
            self._set(job_id, stage="copying")
            self.settings.collection_dir.mkdir(parents=True, exist_ok=True)
            destination = self.settings.collection_dir / f"windows-events-{job_id}.json"
            result = self._command([self.settings.vboxmanage, "guestcontrol", self.settings.vm_name, "copyfrom", "--username", self.settings.username,
                                    "--passwordfile", credential_path, self.settings.output_file, str(destination)])
            self._diagnostic(job_id, "copy", result, password)
            self._require_success(result, "The collector output file is missing or could not be copied from Windows.")
            self._set(job_id, stage="validating")
            if not destination.is_file() or destination.stat().st_size == 0:
                raise CollectionError("The copied collector output is missing or empty.")
            try:
                records = json.loads(destination.read_text(encoding="utf-8-sig"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CollectionError("The collector output is not valid JSON.") from exc
            if not isinstance(records, list):
                raise CollectionError("The collector output has an unexpected JSON format.")
            self._set(job_id, copied_file={"fresh": True, "size": destination.stat().st_size, "valid_json": True})
            self._set(job_id, stage="ingesting")
            summary = self.ingest_records(records)
            self._set(job_id, stage="completed", status="completed", completed_at=self._now(), collected=len(records), summary=summary)
        except CollectionError as exc:
            self._set(job_id, stage="failed", status="failed", error=str(exc), completed_at=self._now())
        except Exception:
            self._set(job_id, stage="failed", status="failed", error="Telemetry ingestion failed.", completed_at=self._now())
        finally:
            password = ""
            if credential_path:
                try:
                    os.unlink(credential_path)
                except FileNotFoundError:
                    pass
            with self._lock:
                self._active = False
