import os
import shlex
import signal
import subprocess
import sys
import time

VERBOSE = False

# --timeout seconds; None = config/module defaults, 0 = no limit
TIMEOUT_OVERRIDE: int | None = None
TIMEOUT_CAP = 86400

IS_INTERRUPTED = False
LAST_SIGINT = 0.0
# Every running subprocess, so one Ctrl+C kills them all
CURRENT_PROCESSES: set = set()
USER_CONFIG: dict | None = None
USER_CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".webbuddy", "config.yaml")

IS_COLOR = bool(not os.environ.get("NO_COLOR") and sys.stdout.isatty())


def Paint(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if IS_COLOR else text


def Banner(text: str) -> str:
    return Paint("33", text)


def Dim(text: str) -> str:     return Paint("2", text)
def Cyan(text: str) -> str:    return Paint("36", text)
def Green(text: str) -> str:   return Paint("32", text)
def Red(text: str) -> str:     return Paint("31", text)
def Yellow(text: str) -> str:  return Paint("33", text)
def Bold(text: str) -> str:    return Paint("1", text)
def Magenta(text: str) -> str: return Paint("95", text)


SEVERITY_COLOR = {
    "critical": Red,
    "high":     Red,
    "medium":   Yellow,
    "low":      Cyan,
    "info":     Dim,
}


def SeverityColor(severity: str, text: str) -> str:
    return SEVERITY_COLOR.get((severity or "info").lower(), Dim)(text)


# [HIGH], [i] for info; optionally padded
def SeverityTag(severity: str, width: int = 0) -> str:
    Severity = (severity or "info").lower()
    Label = "i" if Severity == "info" else Severity.upper()
    Tag = f"[{Label}]"
    return Tag.ljust(width) if width else Tag


# ASCII fallback when the console can't encode the glyph
def Glyph(symbol: str, fallback: str) -> str:
    Encoding = getattr(sys.stdout, "encoding", "") or "ascii"
    try:
        symbol.encode(Encoding)
        return symbol
    except Exception:
        return fallback


# Colour the tag only; leading whitespace stays ahead of it
def Tagged(tag: str, code: str, message: str) -> str:
    Index = 0
    while Index < len(message) and message[Index] in " \n\t":
        Index += 1
    return f"{message[:Index]}{Paint(code, tag)} {message[Index:]}"


def Info(message: str) -> None:
    print(Tagged("[i]", "36", message))


def Ok(message: str) -> None:
    print(Tagged("[+]", "32", message))


def Warn(message: str) -> None:
    print(Tagged("[!]", "33", message))


def Error(message: str) -> None:
    print(Tagged("[!]", "31", message))


def Note(message: str) -> None:
    print(Tagged("[*]", "36", message))


def InstallInterruptHandler() -> None:
    global IS_INTERRUPTED, LAST_SIGINT
    IS_INTERRUPTED = False
    LAST_SIGINT = 0.0
    signal.signal(signal.SIGINT, OnSigint)


# One press skips the current module, two within 2s quit
def OnSigint(signalNumber, frame) -> None:
    global IS_INTERRUPTED, LAST_SIGINT
    Now = time.monotonic()
    if Now - LAST_SIGINT < 2.0:
        Error("\nCtrl+C again - exiting Web Buddy")
        KillCurrent()
        os._exit(130)
    LAST_SIGINT = Now
    IS_INTERRUPTED = True
    Warn("\nCtrl+C, skipping the current module (press again within 2s to quit)")
    KillCurrent()


def KillCurrent() -> None:
    for Process in list(CURRENT_PROCESSES):
        Kill(Process)


# Logged tools run in their own shell group; kill the whole group
def Kill(process: subprocess.Popen) -> None:
    try:
        if getattr(process, "isgroup", False):
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except (OSError, ProcessLookupError):
        pass


def ClearInterrupt() -> None:
    global IS_INTERRUPTED
    IS_INTERRUPTED = False


def LoadUserConfig() -> dict:
    global USER_CONFIG
    if USER_CONFIG is None:
        import yaml
        try:
            with open(USER_CONFIG_PATH) as File:
                Loaded = yaml.safe_load(File) or {}
            USER_CONFIG = Loaded if isinstance(Loaded, dict) else {}
            Info(f"User config loaded -> {USER_CONFIG_PATH}")
        except FileNotFoundError:
            USER_CONFIG = {}
        except Exception as Problem:
            Warn(f"Ignoring unreadable {USER_CONFIG_PATH}: {Problem}")
            USER_CONFIG = {}
    return USER_CONFIG


# --timeout, then config per-tool, config default, module default, cap
def GetToolTimeout(name: str, default: int | None = None) -> int:
    if TIMEOUT_OVERRIDE is not None:
        return TIMEOUT_OVERRIDE or TIMEOUT_CAP
    Timeouts = LoadUserConfig().get("timeouts") or {}
    return Timeouts.get(name) or Timeouts.get("default") or default or TIMEOUT_CAP


def RunTool(command, output, name: str = "general", timeout: int | None = None, retries: int = 1,
            **keywords) -> subprocess.Popen | None:
    Retries = LoadUserConfig().get("retries") or {}
    Timeout = GetToolTimeout(name, timeout)
    Attempts = max(1, int(Retries.get(name) or Retries.get("default") or retries))

    Process = None
    for Attempt in range(Attempts):
        if IS_INTERRUPTED:
            raise KeyboardInterrupt

        Start = time.monotonic()
        Process = Popen(command, output, name=name, **keywords)
        CURRENT_PROCESSES.add(Process)

        try:
            Process.wait(timeout=Timeout)
        except subprocess.TimeoutExpired:
            Kill(Process)
            Process.wait()
            if Attempt < Attempts - 1:
                Warn(f"  {name} timed out, retrying ({Attempt + 2}/{Attempts})...")
                continue
            raise TimeoutError(f"{name} timed out after {Timeout}s")
        except KeyboardInterrupt:
            Kill(Process)
            Process.wait()
            raise
        finally:
            CURRENT_PROCESSES.discard(Process)

        if IS_INTERRUPTED:
            raise KeyboardInterrupt

        if VERBOSE:
            Duration = f"{time.monotonic() - Start:.1f}s"
            if Process.returncode == 0:
                Ok(f"       {name}  {Duration}")
            else:
                Error(f"       {name}  {Duration}  exit {Process.returncode}")

        if Process.returncode != 0 and Attempt < Attempts - 1:
            Warn(f"  {name} failed (exit {Process.returncode}), retrying ({Attempt + 2}/{Attempts})...")
            continue
        break

    return Process


def Popen(command, output, name: str = "general", **keywords) -> subprocess.Popen:
    if VERBOSE:
        Display = command if isinstance(command, str) else " ".join(command)
        print(Dim(f"       [>] {Display}"))
    Command = command
    LogDirectory = os.environ.get("WEBBUDDY_LOG_DIR")
    if LogDirectory:
        ToolLog = shlex.quote(os.path.join(LogDirectory, f"{name}.log"))
        if isinstance(Command, list):
            Command = " ".join(shlex.quote(Part) for Part in Command)
        # Tee stdout and stderr into the tool log
        Command = f"{{ {Command}; }} 2>>{ToolLog} | tee -a {ToolLog}"
        keywords["shell"] = True
    elif "stderr" not in keywords and not VERBOSE:
        # Keep tool banners off the progress UI
        keywords["stderr"] = subprocess.DEVNULL
    IsShell = bool(keywords.get("shell"))
    if IsShell:
        keywords["start_new_session"] = True
    Process = subprocess.Popen(Command, stdout=output, **keywords)
    Process.isgroup = IsShell
    return Process


def CountLines(path: str) -> int:
    if not os.path.isfile(path):
        return 0
    with open(path, errors="ignore") as File:
        return sum(1 for Line in File if Line.strip())
