"""Static rule tests. No examples run at import time."""
import os
import subprocess

import yaml


def check_command():
    value = input()
    # ruleid: py-taint-command-injection
    subprocess.run(value, shell=True)
    # ok: py-taint-command-injection
    subprocess.run(["echo", value], shell=False)


def check_query(cursor):
    value = input()
    # ruleid: py-taint-sql-injection
    cursor.execute("SELECT " + value)
    # ok: py-taint-sql-injection
    cursor.execute("SELECT ?", (value,))


def check_loader():
    value = input()
    # ruleid: py-taint-unsafe-deserialization
    yaml.load(value, Loader=yaml.UnsafeLoader)
    # ok: py-taint-unsafe-deserialization
    yaml.load(value, Loader=yaml.SafeLoader)
    # ok: py-taint-unsafe-deserialization
    yaml.load(value, yaml.SafeLoader)
    # ok: py-taint-unsafe-deserialization
    yaml.load(value, yaml.CSafeLoader)
    # ruleid: py-taint-unsafe-deserialization
    yaml.load(value, yaml.UnsafeLoader)
    # ok: py-taint-unsafe-deserialization
    yaml.safe_load(value)


def check_file(request):
    name = request.GET["name"]
    # ruleid: py-taint-path-traversal
    open(name)
    # ok: py-taint-path-traversal
    open(os.path.basename(name))
