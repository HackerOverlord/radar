"""Radar as a normal desktop app (what Radar.exe runs).

* One process runs everything: the website (waitress) and the background news worker.
* A tray icon next to the clock: Open Radar, Sweep now, Health, Settings, Start with Windows, Quit.
* Opens in its own app window (Edge / Chrome "app mode"), falling back to your normal browser.
* Your data and settings live in %LOCALAPPDATA%\\Radar (Windows) or ~/.radar (Mac/Linux):
      .env (your keys and settings) · radar.db · radar.log · vapid_private.pem
* Starting it a second time just opens the window of the copy that's already running.

    Radar.exe                 start (or open the window if already running)
    Radar.exe --background    start without opening a window (used by "Start with Windows")
"""
import logging
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from logging.handlers import RotatingFileHandler
from pathlib import Path

APP = "Radar"
HOST = "127.0.0.1"


# --- where things live ------------------------------------------------------------------------------------
def bundle_dir():
    """Folder with the app's own files (templates, icons, .env.example). Inside the .exe when frozen."""
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))


def data_dir():
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        d = base / APP
    else:
        d = Path.home() / ".radar"
    d.mkdir(parents=True, exist_ok=True)
    return d


def port():
    try:
        return int(os.environ.get("RADAR_PORT", "5000"))
    except ValueError:
        return 5000


def url(path="/"):
    return f"http://{HOST}:{port()}{path}"


# --- first run ----------------------------------------------------------------------------------------------
def _old_project_dirs():
    """Where the earlier Python version of Radar might be: the current folder and the folders above
    Radar.exe (it's usually built in radar-app/dist/Radar)."""
    here = Path(sys.executable).resolve().parent
    dirs = [Path.cwd(), here, here.parent, here.parent.parent, here.parent.parent.parent]
    seen, out = set(), []
    for d in dirs:
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _import_old_data(data):
    """Bring over the database, push key and login key from the Python version, once."""
    import sqlite3
    for d in _old_project_dirs():
        old_db = d / "data" / "radar.db"
        if old_db.is_file() and not (data / "radar.db").exists():
            src = sqlite3.connect(str(old_db))
            dst = sqlite3.connect(str(data / "radar.db"))
            with dst:
                src.backup(dst)  # safe copy even while the old version is running
            src.close()
            dst.close()
            for name in ("vapid_private.pem", "secret_key"):
                if (d / "data" / name).is_file() and not (data / name).exists():
                    shutil.copy(d / "data" / name, data / name)
            return d
    return None


def first_run_setup(data):
    """Create .env the first time. If the earlier Python version of Radar is found, copy its .env and
    its database so your keys, stories, saved items and phone alerts carry over."""
    env = data / ".env"
    if env.exists():
        return False
    _import_old_data(data)
    existing = next((d / ".env" for d in _old_project_dirs() if (d / ".env").is_file()), None)
    if existing:
        shutil.copy(existing, env)
    else:
        template = bundle_dir() / ".env.example"
        text = template.read_text(encoding="utf-8") if template.exists() else ""
        text = text.replace("SECRET_KEY=\n", f"SECRET_KEY={secrets.token_hex(32)}\n")
        env.write_text(text, encoding="utf-8")
    return True


def configure_environment():
    """Must run before anything from radar.* is imported: points all storage at the data folder."""
    data = data_dir()
    created = first_run_setup(data)
    try:
        from dotenv import load_dotenv
        load_dotenv(data / ".env", override=True)
    except ImportError:
        pass
    os.environ["RADAR_DESKTOP"] = "1"   # lets the web pages offer desktop-only helpers
    os.environ.setdefault("RADAR_DB", str(data / "radar.db"))
    os.environ.setdefault("RADAR_KIT_DIR", str(data / "kits"))
    os.environ.setdefault("VAPID_KEY_FILE", str(data / "vapid_private.pem"))
    return data, created


def setup_logging(data):
    handler = RotatingFileHandler(data / "radar.log", maxBytes=2_000_000, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)

    class _ToLog:  # the app prints progress lines; with no console window, send them to radar.log
        def write(self, s):
            s = s.strip()
            if s:
                logging.info(s)

        def flush(self):
            pass
    if sys.stdout is None or getattr(sys, "frozen", False):
        sys.stdout = sys.stderr = _ToLog()


# --- Start menu ------------------------------------------------------------------------------------------------
def _on_windows():
    return os.name == "nt"


def start_menu_shortcut():
    """Put "Radar" in the Start menu, pointing at THIS Radar.exe, so Windows search finds the real app.
    (Clicking it starts Radar, or opens the window if Radar is already running.) Refreshed on every start,
    so it follows Radar.exe if you move the folder. Windows app only; failures are just logged."""
    if not _on_windows() or not getattr(sys, "frozen", False):
        return
    try:
        programs = Path(os.environ["APPDATA"]) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        lnk, exe = programs / "Radar.lnk", Path(sys.executable)
        q = lambda p: str(p).replace("'", "''")   # PowerShell single-quoted string
        script = (f"$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{q(lnk)}'); "
                  f"$s.TargetPath = '{q(exe)}'; $s.WorkingDirectory = '{q(exe.parent)}'; "
                  f"$s.IconLocation = '{q(exe)},0'; $s.Description = 'Radar: AI-security & cybersecurity news'; "
                  "$s.Save()")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=30, check=True,
                       capture_output=True)
        logging.info("start menu shortcut ready: %s -> %s", lnk, exe)
    except Exception as exc:   # never stop Radar over a shortcut
        logging.warning("couldn't create the Start menu shortcut: %s", exc)


# --- single instance ----------------------------------------------------------------------------------------
def already_running():
    import urllib.request
    try:
        with urllib.request.urlopen(url("/healthz"), timeout=2) as r:
            return r.status == 200
    except Exception:
        return False


# --- app window ------------------------------------------------------------------------------------------------
def _browsers():
    pf = [os.environ.get(k, "") for k in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA")]
    return [Path(p) / rel for p in pf if p for rel in (
        "Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe")]


def open_browser_settings():
    """Open the browser's notification settings INSIDE Radar's own window profile (the app window has
    no address bar, so Edge's 'quiet' permission bell and its site settings are hard to reach)."""
    if os.name != "nt":
        return False
    for exe in _browsers():
        if exe.exists():
            page = ("edge://settings/content/notifications" if "Edge" in str(exe)
                    else "chrome://settings/content/notifications")
            try:
                subprocess.Popen([str(exe), f"--user-data-dir={data_dir() / 'window'}", "--disable-extensions",
                                  "--disable-sync", "--no-first-run", "--no-default-browser-check", page],
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                return True
            except OSError:
                continue
    return False


def open_window(path="/"):
    """Open Radar in its own window (no tabs or address bar) using Edge or Chrome, else the browser."""
    target = url(path)
    if os.name == "nt":
        browsers = _browsers()
        # Radar's window gets its OWN browser profile (kept in %LOCALAPPDATA%\Radar\window) with
        # extensions switched off. Using your everyday Edge profile meant every extension you have
        # (ad blockers, password managers...) ran inside Radar and could pop up over it. Sync is off too:
        # Radar's window has no use for your passwords, history or favourites.
        profile = data_dir() / "window"
        for exe in browsers:
            if exe.exists():
                try:
                    subprocess.Popen([str(exe), f"--app={target}", "--window-size=1200,900",
                                      f"--user-data-dir={profile}", "--disable-extensions", "--disable-sync",
                                      "--no-first-run", "--no-default-browser-check"],
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    return
                except OSError:
                    continue
    webbrowser.open(target)


def open_file(path):
    try:
        if os.name == "nt":
            os.startfile(str(path))  # noqa: S606 - opens .env in Notepad / folder in Explorer
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as exc:
        logging.warning("could not open %s: %s", path, exc)


# --- start with Windows ---------------------------------------------------------------------------------------
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_enabled():
    if os.name != "nt":
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP)
            return True
    except OSError:
        return False


def set_autostart(enable):
    if os.name != "nt":
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if enable:
            exe = sys.executable if getattr(sys, "frozen", False) else f'"{sys.executable}" -m radar.desktop'
            cmd = f'"{exe}" --background' if getattr(sys, "frozen", False) else f"{exe} --background"
            winreg.SetValueEx(k, APP, 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(k, APP)
            except OSError:
                pass


# --- tray icon ---------------------------------------------------------------------------------------------------
def run_tray(data, stop):
    """Blocks until Quit. Returns False if no tray is available (e.g. a server with no desktop)."""
    try:
        import pystray
        from PIL import Image
    except Exception as exc:  # no display / not installed: run without a tray
        logging.info("tray unavailable (%s); running in the background", exc.__class__.__name__)
        return False
    from .pipeline import run_cycle
    icon_file = bundle_dir() / "radar" / "static" / "icon-192.png"
    image = Image.open(icon_file) if icon_file.exists() else Image.new("RGB", (64, 64), (63, 182, 168))

    def sweep(icon, item):
        threading.Thread(target=run_cycle, args=(("feeds", "advisories", "kev", "agencies", "agents"),),
                         kwargs={"force": True}, daemon=True).start()
        icon.notify("Checking all sources and running the agent team now.", APP)

    def toggle_autostart(icon, item):
        set_autostart(not autostart_enabled())

    def quit_app(icon, item):
        stop.set()
        icon.stop()

    items = [
        pystray.MenuItem("Open Radar", lambda i, it: open_window("/"), default=True),
        pystray.MenuItem("Sweep now", sweep),
        pystray.MenuItem("Health", lambda i, it: open_window("/health")),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Settings (.env)…", lambda i, it: open_file(data / ".env")),
        pystray.MenuItem("Open data folder", lambda i, it: open_file(data)),
    ]
    if os.name == "nt":
        items.append(pystray.MenuItem("Start with Windows", toggle_autostart,
                                      checked=lambda item: autostart_enabled()))
    items += [pystray.Menu.SEPARATOR, pystray.MenuItem("Quit Radar", quit_app)]
    icon = pystray.Icon(APP, image, "Radar: AI & cyber news", menu=pystray.Menu(*items))
    icon.run()
    return True


# --- main ------------------------------------------------------------------------------------------------------------
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    background = "--background" in argv

    if already_running():  # second launch: just show the window of the running copy
        if not background:
            open_window("/")
        return 0

    data, created = configure_environment()
    setup_logging(data)
    logging.info("Radar starting (data folder: %s)", data)

    # Import only now, so everything uses the data folder configured above
    from waitress import create_server

    from . import db
    from .web import app
    from .worker import make_scheduler

    db.init()
    scheduler = make_scheduler(background=True)
    scheduler.start()

    server = create_server(app, host=HOST, port=port(), threads=8, ident=APP)
    threading.Thread(target=server.run, daemon=True, name="web").start()
    logging.info("Radar running at %s", url())
    threading.Thread(target=start_menu_shortcut, daemon=True, name="start-menu").start()

    stop = threading.Event()
    if created:
        open_file(data / ".env")  # first run: let them paste their API keys
    if not background:
        time.sleep(0.8)
        open_window("/")

    try:
        if not run_tray(data, stop):
            while not stop.is_set():  # no tray (server / CI): keep running until Ctrl+C
                stop.wait(3600)
    except KeyboardInterrupt:
        pass
    finally:
        logging.info("Radar stopping")
        try:
            scheduler.shutdown(wait=False)
        except Exception:
            pass
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
