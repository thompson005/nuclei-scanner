"""
Technieum Recon Workflow — Scanner Orchestrator
Runs the full 7-phase recon pipeline: Bash scripts (via WSL) + Python AI logic.
Streams stdout to the Flask SSE endpoint via a shared queue.
"""
import os
import subprocess
import json
import queue
import threading
import tempfile
import shlex
from datetime import datetime

from config import (
    SCRIPTS_DIR, REPORTS_DIR, USE_WSL,
    WSL_BASE_DIR, WSL_SCRIPTS_DIR,
    WSL_TEMPLATES_DIR, DETECTED_DISTRO,
    TEMPLATES_DIR, RATE_LIMIT, THREADS, TIMEOUT, win_to_wsl_path,
    NUCLEI_USE_ALL_TEMPLATES,
)
from modules.db import create_scan, update_scan, bulk_insert_vulnerabilities, get_vulnerabilities
from modules.ai_integration import select_templates_with_ai, validate_findings_with_ai
from modules.pipeline_minimal import run_minimal_pipeline
from modules.report_generator import generate_report


_NUCLEI_VERSION_PROBE: dict[bool, str] = {}


def _probe_nuclei_version(force_native: bool = False) -> str:
    """Run nuclei -version once (WSL-aware) for logs and compatibility hints."""
    if force_native in _NUCLEI_VERSION_PROBE:
        return _NUCLEI_VERSION_PROBE[force_native]
    try:
        proc = subprocess.run(
            _build_nuclei_command(["nuclei", "-version"], force_native=force_native),
            capture_output=True,
            text=True,
            timeout=90,
            encoding="utf-8",
            errors="replace",
        )
        blob = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        _NUCLEI_VERSION_PROBE[force_native] = blob[:1200] if blob else "(empty nuclei -version output)"
    except Exception as exc:
        _NUCLEI_VERSION_PROBE[force_native] = f"(nuclei version probe failed: {exc})"
    return _NUCLEI_VERSION_PROBE[force_native]


def _env_enabled(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _pipeline_fallback_enabled() -> bool:
    return _env_enabled("TECHNIEUM_PIPELINE_FALLBACK", True)


def _pipeline_minimal_forced() -> bool:
    mode = os.getenv("TECHNIEUM_PIPELINE_MODE", "").strip().lower()
    return mode in ("minimal", "minimal_python", "python")


def _wsl_base_command() -> list[str]:
    cmd = ["wsl"]
    if DETECTED_DISTRO:
        cmd += ["-d", DETECTED_DISTRO]
    return cmd


def probe_wsl_status(timeout: int = 8) -> dict:
    """Fast WSL health check for scan preflight and Settings status."""
    if not USE_WSL:
        return {
            "enabled": False,
            "ok": None,
            "distro": DETECTED_DISTRO,
            "error_preview": "",
        }
    try:
        proc = subprocess.run(
            _wsl_base_command() + ["bash", "-lc", "echo technieum-wsl-ok"],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            env={
                "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"),
                "WSLENV": "",
            },
        )
        blob = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        ok = proc.returncode == 0 and "technieum-wsl-ok" in blob
        return {
            "enabled": True,
            "ok": ok,
            "distro": DETECTED_DISTRO,
            "returncode": proc.returncode,
            "error_preview": "" if ok else blob[:800],
        }
    except FileNotFoundError:
        return {
            "enabled": True,
            "ok": False,
            "distro": DETECTED_DISTRO,
            "returncode": 127,
            "error_preview": "wsl.exe was not found. Install Windows Subsystem for Linux.",
        }
    except Exception as exc:
        return {
            "enabled": True,
            "ok": False,
            "distro": DETECTED_DISTRO,
            "returncode": 1,
            "error_preview": str(exc)[:800],
        }


def probe_nuclei_status(timeout: int = 10, force_native: bool = False) -> dict:
    """Fast nuclei availability check in the configured execution mode."""
    try:
        proc = subprocess.run(
            _build_nuclei_command(["nuclei", "-version"], force_native=force_native),
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        blob = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "version": blob.splitlines()[0][:240] if blob else "",
            "error_preview": "" if proc.returncode == 0 else blob[:800],
        }
    except FileNotFoundError:
        return {
            "ok": False,
            "returncode": 127,
            "version": "",
            "error_preview": "nuclei executable not found in PATH.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "returncode": 1,
            "version": "",
            "error_preview": str(exc)[:800],
        }


def _log_wsl_failure_help(scan_id: int, status: dict) -> None:
    preview = (status.get("error_preview") or "").strip()
    _emit_log(scan_id, "[WSL] Preflight failed before the bash recon pipeline could run.")
    if preview:
        _emit_log(scan_id, f"[WSL] {preview}")
    if "REGDB_E_CLASSNOTREG" in preview or "Class not registered" in preview:
        _emit_log(
            scan_id,
            "[WSL] Windows reports REGDB_E_CLASSNOTREG. Repair or reinstall the WSL app/feature, then reboot.",
        )
    _emit_log(scan_id, "[WSL] Full recon requires a healthy WSL distro with ProjectDiscovery tools installed.")
    _emit_log(scan_id, "[WSL] To force native mode, set TECHNIEUM_USE_WSL=0 and install nuclei.exe in PATH.")


# Global dict of scan_id → Queue for SSE streaming
scan_queues: dict[int, queue.Queue] = {}

# In-memory log ring (per scan) so clients can catch up after tab sleep / SSE drops.
# Queue alone is not enough: a zombie SSE consumer can drain messages while the UI is away.
MAX_SCAN_LOG_LINES = 120_000
SCAN_LOG_TRIM_TO = 80_000
scan_log_buffers: dict[int, list[str]] = {}
scan_log_base_seq: dict[int, int] = {}
scan_log_lock = threading.Lock()
running_scan_ids: set[int] = set()
running_scan_lock = threading.Lock()


def get_log_queue(scan_id: int) -> queue.Queue:
    """Get or create a log queue for a given scan."""
    if scan_id not in scan_queues:
        scan_queues[scan_id] = queue.Queue()
    return scan_queues[scan_id]


_scan_log_file_handles: dict[int, object] = {}
_scan_log_file_lock = threading.Lock()


def _get_log_file(scan_id: int):
    """Return (or open) a buffered file handle for the scan's on-disk log."""
    with _scan_log_file_lock:
        if scan_id not in _scan_log_file_handles:
            try:
                # Lazy: we don't know the domain here, so write to a shared logs dir
                logs_dir = os.path.join(REPORTS_DIR, "_scan_logs")
                os.makedirs(logs_dir, exist_ok=True)
                fh = open(
                    os.path.join(logs_dir, f"scan_{scan_id}.log"),
                    "a", encoding="utf-8", buffering=1
                )
                _scan_log_file_handles[scan_id] = fh
            except Exception:
                _scan_log_file_handles[scan_id] = None
        return _scan_log_file_handles.get(scan_id)


def _close_log_file(scan_id: int):
    with _scan_log_file_lock:
        fh = _scan_log_file_handles.pop(scan_id, None)
        if fh:
            try:
                fh.close()
            except Exception:
                pass


def _emit_log(scan_id: int, msg: str) -> None:
    """Append to durable buffer, write to disk log, and notify live SSE consumers."""
    with scan_log_lock:
        buf = scan_log_buffers.setdefault(scan_id, [])
        base = scan_log_base_seq.setdefault(scan_id, 0)
        seq = base + len(buf)
        buf.append(msg)
        while len(buf) > MAX_SCAN_LOG_LINES:
            drop = len(buf) - SCAN_LOG_TRIM_TO
            del buf[:drop]
            scan_log_base_seq[scan_id] = scan_log_base_seq.get(scan_id, 0) + drop
    # Write to disk (survives Flask restart — operator can review past scan logs)
    fh = _get_log_file(scan_id)
    if fh:
        try:
            fh.write(msg + "\n")
        except Exception:
            pass
    get_log_queue(scan_id).put(("line", seq, msg))


def _emit_complete(scan_id: int) -> None:
    get_log_queue(scan_id).put(("done",))


def get_scan_logs_after(scan_id: int, after_seq: int) -> dict:
    """
    Return log lines with sequence number strictly greater than after_seq.
    next_seq is the next line that will be assigned when the scan continues.
    """
    with scan_log_lock:
        buf = scan_log_buffers.get(scan_id)
        if not buf:
            base = scan_log_base_seq.get(scan_id, 0)
            return {"lines": [], "next_seq": base}
        base = scan_log_base_seq.get(scan_id, 0)
        lines: list[dict] = []
        for i, msg in enumerate(buf):
            s = base + i
            if s > after_seq:
                lines.append({"seq": s, "message": msg})
        next_seq = base + len(buf)
        return {"lines": lines, "next_seq": next_seq}


def is_scan_active(scan_id: int) -> bool:
    """Return True when a Python scan worker is actively running for this scan id."""
    with running_scan_lock:
        return scan_id in running_scan_ids


def _build_wsl_command(script_name: str, target_domain: str, extra_args: str = "", scan_mode: str = "quick") -> list[str]:
    """
    Build the correct command to execute a bash script.
    On Windows: routes through WSL with a CLEAN PATH (no Windows paths).
    On Linux: runs bash directly.
    """
    if USE_WSL:
        # Use a clean Linux-only PATH — do NOT inherit Windows PATH
        # This avoids "Program Files (x86)" parentheses breaking bash -c
        clean_path = (
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
            "/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
        )
        bash_cmd = (
            f'export PATH="{clean_path}"; '
            f'export TECHNIEUM_SCAN_MODE="{scan_mode}"; '
            f"cd '{WSL_BASE_DIR}' && "
            f"bash '{WSL_SCRIPTS_DIR}/{script_name}' '{target_domain}'"
        )
        if extra_args:
            bash_cmd += f" {extra_args}"
        cmd = ["wsl"]
        if DETECTED_DISTRO:
            cmd += ["-d", DETECTED_DISTRO]
        cmd += ["bash", "-c", bash_cmd]
        return cmd
    else:
        script_path = os.path.join(SCRIPTS_DIR, script_name)
        cmd = ["bash", script_path, target_domain]
        if extra_args:
            cmd.append(extra_args)
        return cmd


def _stream_subprocess(cmd: list[str], scan_id: int, env=None, line_callback=None):
    """Run a subprocess and stream its stdout/stderr line-by-line to the log queue."""
    try:
        # On Windows with WSL, use a clean environment to prevent
        # Windows PATH from leaking into bash
        proc_env = None
        if USE_WSL and cmd and cmd[0].lower() == "wsl":
            proc_env = {
                "SystemRoot": os.environ.get("SystemRoot", r"C:\Windows"),
                "WSLENV": "",
            }

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            encoding="utf-8",
            errors="replace",
            env=proc_env if USE_WSL else env,
        )
        for line in iter(proc.stdout.readline, ""):
            line = line.rstrip()
            if line:
                _emit_log(scan_id, line)
                if line_callback:
                    try:
                        line_callback(line)
                    except Exception:
                        pass
        proc.stdout.close()
        proc.wait()
        return proc.returncode
    except FileNotFoundError as e:
        if USE_WSL and "wsl" in str(e).lower():
            _emit_log(scan_id, "[ERROR] WSL is not installed. Run 'wsl --install' in PowerShell (Admin).")
        else:
            _emit_log(scan_id, f"[ERROR] Command not found: {cmd[0]}. Ensure it is installed and in PATH.")
        return 1
    except Exception as e:
        _emit_log(scan_id, f"[ERROR] {e}")
        return 1


def _log(scan_id: int, msg: str):
    """Push a log message to the scan's buffer and live stream."""
    _emit_log(scan_id, msg)


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return [ln.strip() for ln in f if ln.strip()]
    except Exception:
        return []


def _path_for_exec(path: str, force_native: bool = False) -> str:
    return win_to_wsl_path(path) if USE_WSL and not force_native else path


def _build_nuclei_command(parts: list[str], force_native: bool = False) -> list[str]:
    """Build command list for running ProjectDiscovery nuclei."""
    if USE_WSL and not force_native:
        clean_path = (
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
            "/usr/local/go/bin:$HOME/go/bin:$HOME/.local/bin"
        )
        cmd_str = f'export PATH="{clean_path}"; ' + " ".join(shlex.quote(p) for p in parts)
        cmd = ["wsl"]
        if DETECTED_DISTRO:
            cmd += ["-d", DETECTED_DISTRO]
        cmd += ["bash", "-lc", cmd_str]
        return cmd
    return parts


def _resolve_template_paths(target_domain: str) -> list[str]:
    selected_files = os.path.join(REPORTS_DIR, target_domain, "selected_template_files.txt")
    rows = _read_lines(selected_files)
    out: list[str] = []
    seen = set()
    base_abs = os.path.abspath(TEMPLATES_DIR)
    for row in rows:
        p = row.replace("\\", "/")
        if os.path.isabs(p):
            ap = os.path.abspath(p)
        else:
            ap = os.path.abspath(os.path.join(base_abs, p))
        if not ap.startswith(base_abs):
            continue
        if not os.path.isfile(ap):
            continue
        if ap in seen:
            continue
        seen.add(ap)
        out.append(ap)
    return out


def _run_nuclei_phase5(target_domain: str, scan_id: int, *, force_native: bool = False) -> None:
    """Run ProjectDiscovery nuclei using AI-selected templates."""
    domain_dir = os.path.join(REPORTS_DIR, target_domain)
    final_targets = os.path.join(domain_dir, "final_targets.txt")
    output_file = os.path.join(domain_dir, "raw_nuclei.json")
    selected_tags_file = os.path.join(domain_dir, "selected_templates.txt")

    if not os.path.exists(final_targets) or os.path.getsize(final_targets) == 0:
        with open(final_targets, "w", encoding="utf-8") as f:
            f.write(f"https://{target_domain}\n")

    target_rows = _read_lines(final_targets)
    target_count = len(target_rows)
    nuclei_max = int(os.getenv("NUCLEI_MAX_TARGETS", "5000"))
    if nuclei_max > 0 and target_count > nuclei_max:
        target_rows = target_rows[:nuclei_max]
        _emit_log(scan_id, f"[P5] target cap applied: {target_count} -> {len(target_rows)}")

    os.makedirs(domain_dir, exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as _:
        pass

    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", delete=False, suffix="_targets.txt", dir=domain_dir
    ) as tf:
        tf.write("\n".join(target_rows) + ("\n" if target_rows else ""))
        target_list_file = tf.name

    rl = str(os.getenv("RATE_LIMIT", str(RATE_LIMIT)))
    conc = str(os.getenv("THREADS", str(THREADS)))
    tout = str(os.getenv("TIMEOUT", str(TIMEOUT)))
    chunk_size = int(os.getenv("NUCLEI_TEMPLATE_CHUNK_SIZE", "4000"))

    template_paths = _resolve_template_paths(target_domain)
    had_success = False
    nuclei_ver = _probe_nuclei_version(force_native=force_native)
    _emit_log(scan_id, f"[P5] nuclei version: {nuclei_ver.splitlines()[0][:200] if nuclei_ver else '?'}")
    if force_native:
        _emit_log(scan_id, "[P5] WSL fallback mode: running native nuclei from Windows PATH.")
    try:
        if template_paths:
            src = "full inventory" if NUCLEI_USE_ALL_TEMPLATES else "selected template list"
            _emit_log(scan_id, f"[P5] using {src}: {len(template_paths)} files")
            if chunk_size <= 0:
                chunk_size = len(template_paths)
            for idx in range(0, len(template_paths), chunk_size):
                chunk = template_paths[idx: idx + chunk_size]
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", delete=False, suffix="_templates.txt", dir=domain_dir
                ) as cf:
                    lines_out = []
                    for ap in chunk:
                        p = ap.replace("\\", "/")
                        if USE_WSL and not force_native:
                            p = win_to_wsl_path(ap)
                        lines_out.append(p)
                    cf.write("\n".join(lines_out) + ("\n" if lines_out else ""))
                    chunk_file = cf.name
                with tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", delete=False, suffix="_chunk.jsonl", dir=domain_dir
                ) as of:
                    chunk_out = of.name
                try:
                    _emit_log(scan_id, f"[P5] nuclei chunk {idx // chunk_size + 1}: templates={len(chunk)}")
                    tpl_list_path = _path_for_exec(chunk_file, force_native=force_native)
                    silent_flag = [] if os.getenv("NUCLEI_VERBOSE", "").strip() in ("1", "true", "yes") else ["-silent"]
                    cmd_parts = [
                        "nuclei",
                        "-l", _path_for_exec(target_list_file, force_native=force_native),
                        "-t",
                        tpl_list_path,
                        "-jsonl",
                        "-o", _path_for_exec(chunk_out, force_native=force_native),
                        "-rl", rl,
                        "-c", conc,
                        *silent_flag,
                        "-timeout", tout,
                    ]
                    rc = _stream_subprocess(_build_nuclei_command(cmd_parts, force_native=force_native), scan_id)
                    if rc != 0:
                        _emit_log(
                            scan_id,
                            f"[P5] nuclei chunk exited {rc} — check template paths, NUCLEI_TEMPLATES_DIR, "
                            f"and nuclei docs: -t may point to a file listing template paths (one per line). "
                            f"Set NUCLEI_VERBOSE=1 to disable -silent.",
                        )
                    if os.path.exists(chunk_out) and os.path.getsize(chunk_out) > 0:
                        with open(chunk_out, "r", encoding="utf-8", errors="replace") as src, \
                                open(output_file, "a", encoding="utf-8") as dst:
                            dst.write(src.read())
                        had_success = True
                finally:
                    try:
                        os.remove(chunk_file)
                    except Exception:
                        pass
                    try:
                        os.remove(chunk_out)
                    except Exception:
                        pass
        else:
            tags = ""
            if os.path.exists(selected_tags_file):
                tags = "".join(_read_lines(selected_tags_file)).replace(" ", "")
            _emit_log(scan_id, "[P5] AI template file list empty, fallback to tags/default scan")
            cmd_parts = [
                "nuclei",
                "-l", _path_for_exec(target_list_file, force_native=force_native),
                "-jsonl",
                "-o", _path_for_exec(output_file, force_native=force_native),
                "-rl", rl,
                "-c", conc,
                "-silent",
                "-timeout", tout,
            ]
            if tags:
                cmd_parts.extend(["-tags", tags])
                if os.path.isdir(TEMPLATES_DIR):
                    cmd_parts.extend(["-t", _path_for_exec(TEMPLATES_DIR, force_native=force_native)])
            elif os.path.isdir(TEMPLATES_DIR):
                cmd_parts.extend(["-t", _path_for_exec(TEMPLATES_DIR, force_native=force_native)])
            else:
                cmd_parts.extend(["-severity", "critical,high,medium"])
            rc = _stream_subprocess(_build_nuclei_command(cmd_parts, force_native=force_native), scan_id)
            if rc == 0 and os.path.exists(output_file) and os.path.getsize(output_file) > 0:
                had_success = True
            elif rc != 0:
                _emit_log(scan_id, f"[P5] nuclei exited {rc}")
    finally:
        try:
            os.remove(target_list_file)
        except Exception:
            pass

    finding_count = len(_read_lines(output_file))
    _emit_log(scan_id, f"[P5] findings={finding_count} success={'yes' if had_success else 'no'}")

    if not had_success and finding_count == 0:
        # Nuclei ran but produced no output file (or empty file) — warn clearly so
        # the operator knows this is a tool problem, not "the target is clean".
        _emit_log(
            scan_id,
            "[P5] ⚠ WARNING: Nuclei produced no output. This usually means:\n"
            "  • nuclei binary is missing or not in PATH\n"
            "  • Template paths are wrong (check TEMPLATES_DIR in Settings)\n"
            "  • Nuclei exited with a fatal error (set NUCLEI_VERBOSE=1 to see full output)\n"
            "  Phase 6/7 will proceed with zero findings — results are NOT reliable."
        )


def run_full_scan(target_domain: str, scan_id: int, scan_mode: str = "quick"):
    """
    Execute the full 7-phase reconnaissance workflow.
    Runs in a background thread — logs are pushed to scan_queues[scan_id].
    """
    get_log_queue(scan_id)
    with running_scan_lock:
        running_scan_ids.add(scan_id)

    try:
        execution_mode = (
            "WSL (Windows -> Linux)"
            if USE_WSL
            else ("Native Windows" if os.name == "nt" else "Native Linux")
        )
        _emit_log(scan_id, f"{'═'*60}")
        _emit_log(scan_id, f"  TECHNIEUM — Recon Workflow Started")
        _emit_log(scan_id, f"  Target: {target_domain}")
        _emit_log(scan_id, f"  Scan ID: {scan_id}")
        _emit_log(scan_id, f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        _emit_log(scan_id, f"  Mode: {execution_mode}")
        _emit_log(scan_id, f"  Scan Mode: {'DEEP — Full crawl (Katana + GAU + Waybackurls)' if scan_mode == 'deep' else 'QUICK — Fast scan (href scraper)'}")
        _emit_log(scan_id, f"{'═'*60}")
        _emit_log(scan_id, "")

        # Ensure reports directory exists on Windows side
        os.makedirs(os.path.join(REPORTS_DIR, target_domain, "phase1"), exist_ok=True)
        os.makedirs(os.path.join(REPORTS_DIR, target_domain, "phase2"), exist_ok=True)

        # ── PHASE 1/2/4: Unified Shell Pipeline ────────────────────────
        _emit_log(scan_id, "━━━ PHASE 1/2/4: TECHNIEUM PIPELINE ━━━━━━━━━━━━━━━━━━━━")
        update_scan(scan_id, phase="phase1")

        script_file = "technieum.sh"
        pipeline_done = False
        force_native_nuclei = False
        if _pipeline_minimal_forced():
            _emit_log(scan_id, "[PIPELINE] TECHNIEUM_PIPELINE_MODE=minimal; using Python fallback pipeline.")
            run_minimal_pipeline(target_domain, log_callback=lambda msg: _emit_log(scan_id, msg), scan_mode=scan_mode)
            update_scan(scan_id, phase="phase4")
            force_native_nuclei = os.name == "nt"
            pipeline_done = True
        elif os.name == "nt" and not USE_WSL:
            _emit_log(scan_id, "[PIPELINE] Native Windows mode; using Python fallback for Phases 1/2/4.")
            run_minimal_pipeline(target_domain, log_callback=lambda msg: _emit_log(scan_id, msg), scan_mode=scan_mode)
            update_scan(scan_id, phase="phase4")
            force_native_nuclei = True
            pipeline_done = True
        elif USE_WSL:
            wsl_status = probe_wsl_status()
            if not wsl_status.get("ok"):
                _log_wsl_failure_help(scan_id, wsl_status)
                if _pipeline_fallback_enabled():
                    _emit_log(scan_id, "[PIPELINE] Continuing with minimal Python fallback.")
                    run_minimal_pipeline(target_domain, log_callback=lambda msg: _emit_log(scan_id, msg), scan_mode=scan_mode)
                    update_scan(scan_id, phase="phase4")
                    force_native_nuclei = os.name == "nt"
                    pipeline_done = True
                else:
                    raise RuntimeError("WSL preflight failed and TECHNIEUM_PIPELINE_FALLBACK is disabled.")

        if pipeline_done:
            _emit_log(scan_id, "[PIPELINE] Phase 1/2/4 fallback artifacts completed.")
        elif os.path.exists(os.path.join(SCRIPTS_DIR, script_file)):
            cmd = _build_wsl_command(script_file, target_domain, f"'{WSL_TEMPLATES_DIR}'", scan_mode=scan_mode)
            _emit_log(scan_id, f"[PIPELINE] Executing via {'WSL' if USE_WSL else 'bash'}...")
            _emit_log(scan_id, f"[PIPELINE] NucleiVault: {WSL_TEMPLATES_DIR}")

            def _phase_sync(line: str):
                u = line.upper()
                if "PHASE 1" in u or "[P1]" in u:
                    update_scan(scan_id, phase="phase1")
                elif "PHASE 2" in u or "[P2]" in u:
                    update_scan(scan_id, phase="phase2")
                elif "PHASE 3" in u or "[P3]" in u:
                    update_scan(scan_id, phase="phase3")
                elif "PHASE 4" in u or "[P4]" in u:
                    update_scan(scan_id, phase="phase4")
                elif "PHASE 5" in u or "[P5]" in u:
                    update_scan(scan_id, phase="phase5")

            rc = _stream_subprocess(cmd, scan_id, line_callback=_phase_sync)
            if rc != 0:
                _emit_log(scan_id, f"[PIPELINE] ⚠ Script exited with code {rc}")
                raise RuntimeError(f"Pipeline failed with exit code {rc}")
        else:
            _emit_log(scan_id, f"[PIPELINE] ⚠ Script not found: {script_file}")
            if _pipeline_fallback_enabled():
                _emit_log(scan_id, "[PIPELINE] Continuing with minimal Python fallback.")
                run_minimal_pipeline(target_domain, log_callback=lambda msg: _emit_log(scan_id, msg), scan_mode=scan_mode)
                update_scan(scan_id, phase="phase4")
            else:
                raise FileNotFoundError(f"Missing pipeline script: {script_file}")

        _emit_log(scan_id, "")

        # ── PHASE 3: Template list for Nuclei (all files or AI-assisted) ──
        p3_title = (
            "━━━ PHASE 3: FULL TEMPLATE INVENTORY (no AI selection) ━━━━━━━━━━"
            if NUCLEI_USE_ALL_TEMPLATES
            else "━━━ PHASE 3: AI TEMPLATE SELECTION ━━━━━━━━━━━━━━━━━━━━━"
        )
        _emit_log(scan_id, p3_title)
        update_scan(scan_id, phase="phase3")
        select_templates_with_ai(
            target_domain,
            log_callback=lambda msg: _emit_log(scan_id, msg),
        )
        _emit_log(scan_id, "")

        # ── PHASE 5: Nuclei (ProjectDiscovery, Python Orchestrated) ───
        _emit_log(scan_id, "━━━ PHASE 5: NUCLEI SCANNING ━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        update_scan(scan_id, phase="phase5")
        _run_nuclei_phase5(target_domain, scan_id, force_native=force_native_nuclei)
        _emit_log(scan_id, "")

        # ── PHASE 6: AI Validation (Python) ──────────────────────────
        _emit_log(scan_id, "━━━ PHASE 6: AI VALIDATION ━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
        update_scan(scan_id, phase="phase6")

        validated_path = validate_findings_with_ai(
            target_domain, log_callback=lambda msg: _emit_log(scan_id, msg)
        )
        _emit_log(scan_id, "")

        # ── PHASE 7: Database Ingestion ──────────────────────────────
        _emit_log(scan_id, "━━━ PHASE 7: DATABASE & REPORTING ━━━━━━━━━━━━━━━━━━━━━")
        update_scan(scan_id, phase="phase7")

        try:
            with open(validated_path, "r", encoding="utf-8") as f:
                validated = json.load(f)
            if validated:
                confirmed = sum(1 for v in validated if v.get("ai_validated"))
                bulk_insert_vulnerabilities(scan_id, validated)
                deduped_count = len(get_vulnerabilities(scan_id))
                _emit_log(
                    scan_id,
                    f"[PHASE 7] ✔ {len(validated)} raw findings → {deduped_count} unique vulnerabilities "
                    f"({confirmed} AI-confirmed). Deduplicated by (template, host).",
                )
                update_scan(scan_id, total_findings=deduped_count)
            else:
                _emit_log(scan_id, "[PHASE 7]   No findings to insert.")
                validated = []
                update_scan(scan_id, total_findings=0)
        except FileNotFoundError:
            _emit_log(scan_id, "[PHASE 7]   No validated findings file found.")
            validated = []
            update_scan(scan_id, total_findings=0)
        except Exception as e:
            _emit_log(scan_id, f"[PHASE 7] ⚠ DB insert error: {e}")
            validated = []

        # ── Generate Reports ──────────────────────────────────────────
        _emit_log(scan_id, "[PHASE 7] ━━━ Generating Reports ━━━")
        try:
            report_path = generate_report(
                target_domain, scan_id, validated,
                log_callback=lambda msg: _emit_log(scan_id, msg)
            )
        except Exception as e:
            _emit_log(scan_id, f"[PHASE 7] ⚠ Report generation error: {e}")

        # ── Complete ─────────────────────────────────────────────────
        update_scan(
            scan_id,
            status="completed",
            phase="done",
            completed_at=datetime.now().isoformat(),
        )

        _emit_log(scan_id, "")
        _emit_log(scan_id, f"{'═'*60}")
        _emit_log(scan_id, f"  ✔ SCAN COMPLETE — {target_domain}")
        _emit_log(scan_id, f"  Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        _emit_log(scan_id, f"{'═'*60}")
        _emit_complete(scan_id)

    except Exception as e:
        _emit_log(scan_id, f"[FATAL] Unhandled error: {e}")
        update_scan(scan_id, status="failed", error_msg=str(e))
        _emit_complete(scan_id)
    finally:
        with running_scan_lock:
            running_scan_ids.discard(scan_id)
        _close_log_file(scan_id)
