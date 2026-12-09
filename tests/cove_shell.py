"""Helpers for testing Cove's shell functions in isolation."""
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def function(path, name):
    text = (ROOT / path).read_text()
    start = text.index(name + '() {')
    end = text.index('\n}', start) + 2
    return text[start:end] + '\n'


def bash(code, **env):
    return subprocess.run(['bash', '-c', code], text=True, capture_output=True,
                          env={**os.environ, **env})
