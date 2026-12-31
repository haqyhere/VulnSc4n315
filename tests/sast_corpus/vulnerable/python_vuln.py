"""Vulnerable Python corpus samples (STATIC ONLY — NEVER EXECUTED)."""

import hashlib
import os
import pickle
import subprocess
import yaml
import jwt
import requests
from django.utils.safestring import mark_safe

DEBUG = True


def vuln_samples(cursor, user_input, token, payload):
    cursor.execute(f"SELECT * FROM accounts WHERE name = '{user_input}'")
    cursor.execute("DELETE FROM logs WHERE id = " + user_input)
    os.system(f"echo {user_input}")
    subprocess.run(user_input, shell=True)
    pickle.loads(payload)
    yaml.load(payload)
    eval(user_input)
    hashlib.md5(b"password")
    jwt.decode(token, options={"verify_signature": False})
    requests.get("https://api.example.test", verify=False)
    return mark_safe(user_input)
