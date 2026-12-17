"""Optional DLL license blueprint stub.
Set DLL_LICENSE_ENABLED=false in .env if you do not use this module.
If you have a real license.py, replace this file.
"""
from flask import Blueprint

license_bp = Blueprint("license_stub", __name__)
