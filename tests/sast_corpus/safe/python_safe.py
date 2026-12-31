"""Safe Python corpus samples — MUST produce ZERO false positives."""

import hashlib
import json
import subprocess
import yaml
import jwt
import requests
from django.utils.safestring import mark_safe

DEBUG = False


def safe_samples(cursor, user_input, token, payload, secret_key):
    # Parameterized SQL queries
    cursor.execute("SELECT * FROM accounts WHERE name = %s", (user_input,))
    cursor.execute("SELECT id FROM items WHERE active = 1")
    # Subprocess with argument list (no shell=True)
    subprocess.run(["echo", user_input], shell=False, check=True)
    # Safe deserialization
    json.loads(payload)
    yaml.safe_load(payload)
    yaml.load(payload, Loader=yaml.SafeLoader)
    # Non-security hash explicitly marked
    hashlib.md5(b"cache-key", usedforsecurity=False)
    hashlib.sha256(b"integrity").hexdigest()
    # Verified JWT & verified TLS
    jwt.decode(token, secret_key, algorithms=["HS256"])
    requests.get("https://api.example.test", verify=True, timeout=5)
    # Constant static HTML in mark_safe
    return mark_safe("<strong>Static Banner</strong>")
