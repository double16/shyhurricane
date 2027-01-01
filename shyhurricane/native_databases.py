"""Install and supervise the native database servers for one data directory."""

import contextlib
import hashlib
import hmac
import json
import logging
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.request import urlopen

import portalocker
import psutil
import yaml

logger = logging.getLogger(__name__)

_windows_job_handle = None
RELEASES = json.loads(Path(__file__).with_name("managed_database_releases.json").read_text(encoding="utf-8"))
QDRANT_ASSETS = {('Darwin', 'arm64'): 'aarch64-apple-darwin.tar.gz',
    ('Darwin', 'x86_64'): 'x86_64-apple-darwin.tar.gz',
    ('Linux', 'arm64'): 'aarch64-unknown-linux-musl.tar.gz',
    ('Linux', 'x86_64'): 'x86_64-unknown-linux-musl.tar.gz',
    ('Windows', 'x86_64'): 'x86_64-pc-windows-msvc.zip'}


def release(database, system, machine):
    arch = {"amd64": "x86_64", "aarch64": "arm64"}.get(machine.lower(), machine.lower())
    if (system, arch) not in QDRANT_ASSETS:
        raise ValueError(f"Unsupported native database platform {system}/{machine}. Configure {database.upper()}.")
    version = RELEASES[database]["version"]
    if database == "neo4j":
        suffix = "windows.zip" if system == "Windows" else "unix.tar.gz"
        url = f"https://dist.neo4j.org/neo4j-community-{version}-{suffix}"
    else:
        suffix = QDRANT_ASSETS[system, arch]
        url = f"https://github.com/qdrant/qdrant/releases/download/v{version}/qdrant-{suffix}"
    return version, url, RELEASES[database]["sha256"][suffix]


def install(directory, database, system, machine, *, progress=logger.info):
    version, url, digest = release(database, system, machine)
    destination = directory / "releases" / version
    if destination.is_dir():
        return destination
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as stage:
        stage = Path(stage)
        archive = stage / url.rsplit("/", 1)[-1]
        progress(f"Downloading {database} {version}")
        with urlopen(url, timeout=60) as source, archive.open("wb") as output:
            shutil.copyfileobj(source, output)
        progress(f"Verifying SHA-256 for {database} {version}")
        with archive.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError(f"Checksum mismatch for {database} at {archive}")
        progress(f"Installing {database} {version} into {destination}")
        extracted = stage / "extracted"
        kwargs = {"filter": "data"} if archive.name.endswith(".tar.gz") else {}
        shutil.unpack_archive(archive, extracted, **kwargs)
        home = extracted / f"neo4j-community-{version}" if database == "neo4j" else extracted
        executable = ("bin/neo4j.bat" if system == "Windows" else "bin/neo4j") if database == "neo4j" else (
            "qdrant.exe" if system == "Windows" else "qdrant"
        )
        if not (home / executable).is_file():
            raise ValueError(f"{database} archive is missing {executable}")
        home.rename(destination)
    progress(f"Installed {database} {version} into {destination}")
    return destination


def ports(count):
    with contextlib.ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in listeners]


def java_environment():
    env = os.environ.copy()
    java_home = env.get("JAVA_HOME")
    executable = str(Path(java_home) / "bin" / "java") if java_home else shutil.which("java")
    if executable is None or shutil.which(executable) is None:
        raise ValueError("Install Java 21 or newer and set JAVA_HOME or put java on PATH")
    result = subprocess.run([executable, "-version"], capture_output=True, text=True, timeout=10, check=True)
    version = re.search(r'(?m)^(?:openjdk|java) version "(\d+)(?=[."+-])', result.stderr + "\n" + result.stdout)
    if version is None or int(version[1]) < 21:
        raise ValueError("Managed Neo4j requires Java 21 or newer")
    return env


def neo4j_command(directory, home, port, windows, *, auth_enabled=None):
    from shyhurricane.graph.database import memory_environment

    env = java_environment()
    if auth_enabled is None:
        auth_enabled = bool(env.get("NEO4J_PASSWORD"))
    config = directory / "conf"
    config.mkdir(exist_ok=True)
    settings = {
        "server.directories.data": (directory / "store").as_posix(),
        "server.directories.transaction.logs.root": (directory / "transactions").as_posix(),
        "server.directories.logs": (directory / "logs").as_posix(),
        "server.directories.run": (directory / "run").as_posix(),
        "server.default_listen_address": "127.0.0.1",
        "server.bolt.listen_address": f"127.0.0.1:{port}",
        "server.bolt.advertised_address": f"127.0.0.1:{port}",
        "server.http.enabled": "false",
        "server.https.enabled": "false",
        "dbms.usage_report.enabled": "false",
        "dbms.security.auth_enabled": str(bool(auth_enabled)).lower(),
    }
    for item in memory_environment():
        key, value = item.removeprefix("NEO4J_").split("=", 1)
        settings[key.replace("__", "@").replace("_", ".").replace("@", "_")] = value
    (config / "neo4j.conf").write_text("".join(f"{key}={value}\n" for key, value in settings.items()), encoding="utf-8")
    env.update(NEO4J_HOME=str(home), NEO4J_CONF=str(config))
    password = env.pop("NEO4J_PASSWORD", None)
    if windows:
        powershell = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
        ]
        module = 'Import-Module (Join-Path $env:NEO4J_HOME "bin/Neo4j-Management.psd1"); '
        command = powershell + [module + "exit (Invoke-Neo4j console)"]
    else:
        command = [str(home / "bin" / "neo4j"), "console"]
    if password and auth_enabled and not (directory / "store" / "databases" / "system").exists():
        _set_neo4j_initial_password(directory, home, windows, env, password)
    return command, env


def _set_neo4j_initial_password(directory, home, windows, base_env, password):
    # Unix neo4j-admin accepts the password only as a positional argv
    # element: it ignores NEO4J_INIT_PASSWORD and rejects no-argument /
    # stdin prompts (verified against Neo4j 2026.10.0 and 2026.10.2).
    # Windows has no argv form, so keep the PowerShell $env expansion.
    # This runs only before the first start, while no system store
    # exists, because set-initial-password is initial-only.
    if windows:
        powershell = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
        ]
        module = 'Import-Module (Join-Path $env:NEO4J_HOME "bin/Neo4j-Management.psd1"); '
        admin = powershell + [module + "exit (Invoke-Neo4jAdmin dbms set-initial-password $env:NEO4J_INIT_PASSWORD)"]
        admin_env = {**base_env, "NEO4J_INIT_PASSWORD": password}
    else:
        admin = [str(home / "bin" / "neo4j-admin"), "dbms", "set-initial-password", password]
        admin_env = base_env
    logfile = directory / "logs" / "console.log"
    logfile.parent.mkdir(parents=True, exist_ok=True)
    try:
        with logfile.open("ab") as log:
            result = subprocess.run(
                admin, env=admin_env,
                stdout=log, stderr=log, timeout=60, check=False,
            )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Neo4j password initialization timed out. See {logfile}") from None
    if result.returncode:
        raise RuntimeError(f"Neo4j password initialization failed. See {logfile}")


def _qdrant_get_json(endpoint, path):
    url = f"http://{endpoint}/{path}" if path else f"http://{endpoint}/"
    with urlopen(url, timeout=2) as response:
        status = getattr(response, "status", None)
        if isinstance(status, int) and status != 200:
            raise ValueError(f"Qdrant {path or '/'} returned HTTP {status}")
        payload = response.read()
    try:
        parsed = json.loads(payload)
    except (TypeError, ValueError) as error:
        raise ValueError(f"Qdrant {path or '/'} did not return JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError(f"Qdrant {path or '/'} did not return a JSON object")
    return parsed


def _qdrant_ready(endpoint):
    with urlopen(f"http://{endpoint}/readyz", timeout=2) as response:
        response.read()
    # A bare HTTP 200 proves nothing: only Qdrant serves a root document
    # identifying itself by title and version.
    root = _qdrant_get_json(endpoint, "")
    title = root.get("title")
    version = root.get("version")
    if not isinstance(title, str) or "qdrant" not in title.lower() or not isinstance(version, str) or not version:
        raise ValueError("Qdrant root endpoint did not identify a Qdrant server")
    payload = _qdrant_get_json(endpoint, "collections")
    if "status" in payload and payload["status"] != "ok":
        raise ValueError("Qdrant /collections did not report ok")
    result = payload.get("result", payload)
    collections = result.get("collections") if isinstance(result, dict) else None
    if not isinstance(collections, list) or any(
        not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]
        for item in collections
    ):
        raise ValueError("Qdrant /collections did not return a collections list")


def ready(database, endpoint, *, unauthenticated=False):
    if database == "neo4j":
        from neo4j import GraphDatabase

        if unauthenticated:
            auth = None
        else:
            password = os.environ.get("NEO4J_PASSWORD")
            auth = (os.environ.get("NEO4J_USERNAME", "neo4j"), password) if password else None
        with GraphDatabase.driver(endpoint, auth=auth, connection_timeout=2, max_transaction_retry_time=0) as driver:
            driver.execute_query("RETURN 1", database_="neo4j")
    else:
        _qdrant_ready(endpoint)


def _is_auth_error(error):
    from neo4j.exceptions import AuthError

    return isinstance(error, AuthError)


def wait_ready(database, endpoint, process, logfile, stopping, *, unauthenticated=False):
    deadline = time.monotonic() + 120
    while not stopping.is_set() and time.monotonic() < deadline and process.poll() is None:
        try:
            ready(database, endpoint, unauthenticated=unauthenticated)
            return
        except Exception as error:
            # A credential rejection is definitive: retrying cannot help,
            # and the caller may need to rotate the password while stopped.
            # An unauthenticated probe has no credentials to reject, so
            # keep polling it until the child exits or the deadline passes.
            if database == "neo4j" and not unauthenticated and _is_auth_error(error):
                raise
            stopping.wait(0.5)
    raise RuntimeError(f"{database} exited or did not become ready. See {logfile}")


def _alter_neo4j_password(endpoint, password):
    from neo4j import GraphDatabase

    # Bound parameter only: never interpolate the password into Cypher.
    with GraphDatabase.driver(endpoint, auth=None, connection_timeout=2, max_transaction_retry_time=0) as driver:
        driver.execute_query(
            "ALTER USER neo4j SET PASSWORD $password", {"password": password}, database_="neo4j",
        )


_START_ATTEMPTS = 3


class _PortRace(RuntimeError):
    """An allocated port was taken before the child could bind it."""


def _port_available(port):
    try:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    except OSError:
        return False
    return True


def _spawn_child(args, env, directory, logfile, windows, processes):
    with logfile.open("ab") as log:
        process = subprocess.Popen(
            args, cwd=directory, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=not windows, creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if windows else 0,
        )
    processes.append(process)
    return process


def _stop_rotation_process(process, processes):
    try:
        stop_process(process)
    except subprocess.TimeoutExpired:
        if process in processes:
            processes.remove(process)
        raise RuntimeError(f"Neo4j password rotation failed: child PID {process.pid} did not stop") from None
    if process in processes:
        processes.remove(process)


def _try_restore_auth_config(directory, home, port, windows):
    try:
        neo4j_command(directory, home, port, windows, auth_enabled=True)
    except Exception as error:
        return error
    return None


def _rotate_neo4j_password(directory, home, windows, port, endpoint, logfile, processes, stopping, password,
                           process):
    """Rotate the stored neo4j password to ``password``.

    Uses the official password-recovery procedure: stop the server,
    disable authentication, relaunch on the loopback-only bind, set the
    password with a bound Cypher parameter, then restore authentication
    and relaunch. The auth-disabled window is bounded to this sequence
    (and to 127.0.0.1, via ``server.default_listen_address``).
    """
    _stop_rotation_process(process, processes)
    try:
        disabled_args, disabled_env = neo4j_command(directory, home, port, windows, auth_enabled=False)
    except Exception as error:
        raise RuntimeError(f"Neo4j password rotation failed while disabling authentication: {error}") from error
    try:
        disabled_process = _spawn_child(disabled_args, disabled_env, directory, logfile, windows, processes)
    except Exception as error:
        restore_error = _try_restore_auth_config(directory, home, port, windows)
        if restore_error is not None:
            raise RuntimeError(
                f"Neo4j password rotation failed ({error}) and restoring authentication "
                f"configuration failed ({restore_error}). See {logfile}",
            ) from restore_error
        raise RuntimeError(f"Neo4j password rotation failed while starting without authentication: {error}") from error
    try:
        wait_ready("neo4j", endpoint, disabled_process, logfile, stopping, unauthenticated=True)
        _alter_neo4j_password(endpoint, password)
    except Exception as error:
        try:
            stop_process(disabled_process)
        except Exception:
            pass
        finally:
            if disabled_process in processes:
                processes.remove(disabled_process)
        restore_error = _try_restore_auth_config(directory, home, port, windows)
        if restore_error is not None:
            raise RuntimeError(
                f"Neo4j password rotation failed ({error}) and restoring authentication "
                f"configuration failed ({restore_error}). See {logfile}",
            ) from restore_error
        raise RuntimeError(f"Neo4j password rotation failed. See {logfile}") from error
    try:
        _stop_rotation_process(disabled_process, processes)
    except RuntimeError as stop_error:
        restore_error = _try_restore_auth_config(directory, home, port, windows)
        if restore_error is not None:
            raise RuntimeError(
                f"Neo4j password rotation failed ({stop_error}) and restoring authentication "
                f"configuration failed ({restore_error}). See {logfile}",
            ) from restore_error
        raise
    try:
        enabled_args, enabled_env = neo4j_command(directory, home, port, windows, auth_enabled=True)
    except Exception as error:
        raise RuntimeError(f"Neo4j password rotation failed while re-enabling authentication: {error}") from error
    final_process = _spawn_child(enabled_args, enabled_env, directory, logfile, windows, processes)
    wait_ready("neo4j", endpoint, final_process, logfile, stopping)
    return endpoint


def _launch_database(root, database, processes, stopping, *, state=None):
    system = platform.system()
    windows = system == "Windows"
    directory = root / "databases" / database
    home = install(directory, database, system, platform.machine())
    logfile = directory / "logs" / "console.log"
    logfile.parent.mkdir(exist_ok=True)
    if database == "neo4j":
        port, = ports(1)
        allocated_ports = [port]
        args, env = neo4j_command(directory, home, port, windows)
        endpoint = f"bolt://127.0.0.1:{port}"
    else:
        port, grpc = ports(2)
        allocated_ports = [port, grpc]
        config = directory / "qdrant.yaml"
        config.write_text(yaml.safe_dump({
            "storage": {"storage_path": str(directory / "store"), "snapshots_path": str(directory / "snapshots")},
            "service": {"host": "127.0.0.1", "http_port": port, "grpc_port": grpc},
        }), encoding="utf-8")
        args = [str(home / ("qdrant.exe" if windows else "qdrant")), "--config-path", str(config)]
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("QDRANT__")}
        env.update(
            QDRANT__SERVICE__HOST="127.0.0.1",
            QDRANT__SERVICE__HTTP_PORT=str(port),
            QDRANT__SERVICE__GRPC_PORT=str(grpc),
            QDRANT__STORAGE__STORAGE_PATH=str(directory / "store"),
            QDRANT__STORAGE__SNAPSHOTS_PATH=str(directory / "snapshots"),
        )
        endpoint = f"127.0.0.1:{port}"
    # ports() releases its probe listeners before configuration, so a local
    # process can claim a port meanwhile. Holding a listener would block
    # the child itself, so re-probe immediately before spawning and let
    # start_database retry with fresh ports if a port was taken.
    if not all(_port_available(port) for port in allocated_ports):
        raise _PortRace(f"Allocated {database} port was taken before launch")
    # ``state`` is shared by every _launch_database attempt that
    # start_database makes, so rotation happens at most once per
    # start_database call even when a later attempt fails non-auth.
    if state is None:
        state = {}
    while True:
        process = _spawn_child(args, env, directory, logfile, windows, processes)
        try:
            wait_ready(database, endpoint, process, logfile, stopping)
            return endpoint
        except Exception as error:
            password = os.environ.get("NEO4J_PASSWORD") if database == "neo4j" else None
            if (
                database != "neo4j" or state.get("rotated") or not password
                or not _is_auth_error(error)
                or not (directory / "store" / "databases" / "system").exists()
            ):
                raise
            # The stored password differs from NEO4J_PASSWORD. Mark the
            # rotation before attempting it, then use the auth-disabled
            # recovery procedure; set-initial-password is initial-only.
            state["rotated"] = True
            return _rotate_neo4j_password(
                directory, home, windows, port, endpoint, logfile, processes, stopping, password, process,
            )


def start_database(root, database, processes, stopping):
    # Retry only port races and children that exited before readiness (the
    # bind-failure signature); a still-running child, a launch error, or
    # stopping must surface instead of leaking or masking a real failure.
    attempt = 0
    state: dict[str, bool] = {}
    while True:
        attempt += 1
        before = len(processes)
        try:
            return _launch_database(root, database, processes, stopping, state=state)
        except _PortRace:
            if attempt >= _START_ATTEMPTS:
                raise
        except RuntimeError:
            if attempt >= _START_ATTEMPTS or len(processes) == before or processes[-1].poll() is None:
                raise
            processes.pop()
        logger.warning("%s launch attempt %d failed; retrying with fresh ports", database, attempt)


def stop_process(process, *, force=True):
    windows = os.name == "nt"
    with contextlib.suppress(OSError):
        if windows:
            if process.poll() is None:
                process.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        if not force:
            raise
        if windows:
            process.kill()
        else:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def windows_job():
    import win32api
    import win32job

    job = win32job.CreateJobObject(None, None)
    limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
    win32job.AssignProcessToJobObject(job, win32api.GetCurrentProcess())
    return job


@contextlib.contextmanager
def database_lock(root):
    directory = Path(root) / "databases"
    directory.mkdir(parents=True, exist_ok=True)
    lock = portalocker.Lock(directory / "owner.lock", timeout=0, fail_when_locked=True)
    try:
        lock.acquire()
    except portalocker.exceptions.LockException:
        raise RuntimeError(f"Another process owns the databases under {directory}") from None
    try:
        yield
    finally:
        lock.release()


def exchange(stream, token, message=None):
    if message is not None:
        payload = json.dumps(message, sort_keys=True).encode()
        signature = hmac.digest(bytes.fromhex(token), payload, "sha256").hex().encode()
        stream.write(signature + b" " + payload + b"\n")
        stream.flush()
        return None
    signature, separator, payload = stream.readline(8192).rstrip(b"\n").partition(b" ")
    expected = hmac.digest(bytes.fromhex(token), payload, "sha256").hex().encode()
    if not separator or not hmac.compare_digest(signature, expected):
        raise ValueError("Invalid database guardian authentication")
    return json.loads(payload)


def guardian_request(record, command):
    nonce = secrets.token_hex(16)
    with socket.create_connection(("127.0.0.1", record["port"]), timeout=3) as conn:
        conn.settimeout(25 if command == "replace" else 30)
        with conn.makefile("rwb") as stream:
            challenge = exchange(stream, record["token"])
            exchange(stream, record["token"], [challenge, nonce, command])
            received, result = exchange(stream, record["token"])
    if received != nonce:
        raise ValueError("Invalid database guardian response")
    if "error" in result:
        raise RuntimeError(result["error"])
    return result


def write_guardian_record(path, record):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False, encoding="utf-8") as stream:
        temporary = Path(stream.name)
        if os.name == "nt":
            import win32api
            import win32con
            import win32security

            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
            owner, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            acl = win32security.ACL()
            acl.AddAccessAllowedAce(win32security.ACL_REVISION, win32con.GENERIC_ALL, owner)
            win32security.SetNamedSecurityInfo(
                str(temporary), win32security.SE_FILE_OBJECT,
                win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
                None, None, acl, None,
            )
        json.dump(record, stream)
    temporary.replace(path)


def guardian(root, database):
    global _windows_job_handle
    if os.name == "nt":
        _windows_job_handle = windows_job()
    directory = root / "databases" / database
    path = directory / "runtime.json"
    processes = []
    with portalocker.Lock(directory / "guardian.lock", timeout=0, fail_when_locked=True), socket.socket() as listener:
        if path.exists():
            raise RuntimeError(f"Unresolved database guardian record at {path}")
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(0.5)
        record = {
            "version": 1, "directory": str(directory), "pid": os.getpid(),
            "created": psutil.Process().create_time(), "port": listener.getsockname()[1],
            "token": secrets.token_hex(32),
        }
        write_guardian_record(path, record)
        try:
            endpoint = start_database(root, database, processes, threading.Event())
            process = processes[0]
            record.update(endpoint=endpoint, child_pid=process.pid)
            write_guardian_record(path, record)
            listener.listen()
            while process.poll() is None:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection:
                    connection.settimeout(3)
                    with connection.makefile("rwb") as stream:
                        try:
                            challenge = secrets.token_hex(16)
                            exchange(stream, record["token"], challenge)
                            received, nonce, command = exchange(stream, record["token"])
                            if received != challenge or command not in {"status", "stop", "replace"}:
                                continue
                            result = {"endpoint": endpoint, "pid": process.pid}
                            if command in {"stop", "replace"}:
                                try:
                                    stop_process(process, force=command == "stop")
                                except subprocess.TimeoutExpired:
                                    result = {"error": f"{database} PID {process.pid} did not stop. "
                                                       f"See {directory / 'logs' / 'console.log'}"}
                            exchange(stream, record["token"], [nonce, result])
                        except (OSError, ValueError, TypeError):
                            continue
        finally:
            for process in processes:
                if process.poll() is None:
                    stop_process(process)
            path.unlink()


def report_install_progress(message):
    print(json.dumps({"install_progress": message}), flush=True)


def recover_guardian_record(path, command):
    try:
        contents = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    record = json.loads(contents)
    if record["version"] != 1 or record["directory"] != str(path.parent):
        raise ValueError("Guardian record does not match database directory")
    pid, created = record["pid"], record["created"]
    if type(pid) is not int or pid <= 0 or type(created) not in (int, float) or not 0 < created < float("inf"):
        raise ValueError("Invalid guardian process identity")

    dead = False
    try:
        process = psutil.Process(pid)
        if process.create_time() != created:
            raise ValueError("Guardian PID was reused")
        # A surviving guardian can still use the interpreter from before an upgrade.
        if process.cmdline()[1:] != command[1:]:
            raise ValueError("Guardian process command line does not match")
    except psutil.NoSuchProcess:
        # The guardian process is dead, so the record is stale regardless
        # of `created` (including a future timestamp from clock skew).
        # On the same boot a database child can outlive its guardian, but
        # the record itself can never belong to a live guardian; clearing
        # it lets recover_database start a fresh guardian.
        dead = True
    except (psutil.Error, ValueError):
        # A process exists but its identity cannot be verified (or the pid
        # was reused). Only a record from a previous boot can be cleared
        # unconditionally: no process from that boot can still be running.
        # On the same boot, refuse rather than clear a live guardian's record.
        if created >= psutil.boot_time():
            raise
        dead = True
    if dead:
        with portalocker.Lock(path.with_name("guardian.lock"), timeout=0, fail_when_locked=True):
            try:
                current = path.read_text(encoding="utf-8")
            except FileNotFoundError:
                return None
            if current != contents:
                raise ValueError("Guardian record changed during recovery")
            path.unlink()
        logger.info("Removed stale database guardian record at %s", path)
        return None
    return record


def recover_database(root, database, stopping):
    from neo4j.exceptions import AuthError

    directory = root / "databases" / database
    path = directory / "runtime.json"
    log = directory / "logs" / "guardian.log"
    command = [sys.executable, "-m", "shyhurricane.native_databases", "--guardian", str(root), database]
    try:
        record = recover_guardian_record(path, command)
        if record is not None:
            status = guardian_request(record, "status")
    except (OSError, ValueError, psutil.Error, KeyError, TypeError, portalocker.exceptions.LockException) as error:
        raise RuntimeError(f"Cannot verify {database} guardian at {path}. See {log}") from error
    if record is not None:
        try:
            ready(database, status["endpoint"])
        except AuthError:
            raise
        except Exception:
            guardian_request(record, "replace")
            deadline = time.monotonic() + 5
            while path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if path.exists():
                raise RuntimeError(f"{database} guardian did not release {path}")
        else:
            if guardian_request(record, "status") != status:
                raise RuntimeError(f"{database} process changed during recovery. See {log}")
            return record, status["endpoint"], False

    install(directory, database, platform.system(), platform.machine(), progress=report_install_progress)
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("ab") as output:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
    deadline = time.monotonic() + 300
    while not stopping.is_set() and time.monotonic() < deadline and process.poll() is None:
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            pass
        else:
            if record["pid"] != process.pid:
                break
            try:
                status = guardian_request(record, "status")
            except (OSError, ValueError):
                pass
            else:
                return record, status["endpoint"], True
        stopping.wait(0.1)
    raise RuntimeError(f"{database} guardian did not start. See {log}")


def supervise(root, databases):
    root = root.resolve()
    managed = []
    stopping = threading.Event()
    owner = os.getppid()
    started = False

    def watch_owner():
        os.read(sys.stdin.fileno(), 1)
        stopping.set()

    threading.Thread(target=watch_owner, daemon=True).start()
    with database_lock(root):
        try:
            endpoints = {}
            for database in databases:
                record, endpoint, created = recover_database(root, database, stopping)
                managed.append((record, created))
                endpoints[database.upper()] = endpoint
            print(json.dumps(endpoints), flush=True)
            started = True
            while not stopping.wait(0.5) and (os.name == "nt" or os.getppid() == owner):
                pass
        finally:
            for record, created in reversed(managed):
                if started or created:
                    with contextlib.suppress(OSError, ValueError, RuntimeError):
                        guardian_request(record, "stop")


@contextlib.contextmanager
def native_databases(root, *, neo4j=True, qdrant=True):
    databases = [name for name, enabled in (("neo4j", neo4j), ("qdrant", qdrant))
                 if enabled and name.upper() not in os.environ]
    if not databases:
        yield
        return
    process = subprocess.Popen(
        [sys.executable, "-m", "shyhurricane.native_databases", str(root), *databases],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        start_new_session=os.name != "nt",
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
    )
    endpoints = {}
    try:
        for message in process.stdout:
            result = json.loads(message)
            if "install_progress" not in result:
                break
            logger.info("%s", result["install_progress"])
        else:
            raise RuntimeError("Native database supervisor exited before reporting readiness")
        if "error" in result:
            raise RuntimeError(result["error"])
        endpoints = result
        os.environ.update(endpoints)
        yield
    finally:
        for name in endpoints:
            os.environ.pop(name, None)
        try:
            process.stdin.close()
            process.wait(timeout=65)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        finally:
            process.stdout.close()


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--guardian":
            guardian(Path(sys.argv[2]), sys.argv[3])
        else:
            supervise(Path(sys.argv[1]), sys.argv[2:])
    except Exception as error:
        print(json.dumps({"error": f"Native database supervisor failed: {error}"}), flush=True)
        sys.exit(1)
