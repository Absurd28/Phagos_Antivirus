"""The frozen program's entry point (PyInstaller): every Phagos command goes through phagos.cli."""
import sys

from phagos.cli import main

if __name__ == "__main__":
    sys.exit(main())
