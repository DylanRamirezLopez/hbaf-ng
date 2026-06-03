"""HBAF NG — compiled entry point for PyInstaller."""
import sys, os

# Ensure the package directory is on path
pkg_dir = os.path.join(os.path.dirname(__file__), 'hbaf_ng')
if os.path.isdir(pkg_dir):
    sys.path.insert(0, os.path.dirname(pkg_dir))

from hbaf_ng.desktop import main
main()
