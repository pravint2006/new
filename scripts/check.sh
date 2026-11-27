#!/bin/sh
set -eu
python3 -m unittest discover -s tests -v
ruff check .
python3 -m remediator.app.demo
