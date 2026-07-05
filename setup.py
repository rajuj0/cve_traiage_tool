"""Compatibility shim so `pip install -e .` works on older pip/setuptools.

All real metadata lives in pyproject.toml; this just delegates to setuptools.
"""
from setuptools import setup

setup()
