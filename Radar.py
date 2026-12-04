"""Entry point for the packaged desktop app (PyInstaller builds Radar.exe from this file)."""
import sys

from radar.desktop import main

if __name__ == "__main__":
    sys.exit(main())
