# AGENTS.md — shircrypt Coding & AI Assistant Guide

`shircrypt` is a memory-safe Rust (`PyO3` `abi3-py311`) cryptographic engine for Telegram MTProto 2.0 with automatic `cryptography` / pure-Python fallback.

## Authoritative Context
- Check `python/shircrypt/__init__.pyi` and `docs/api.md` for exact function signatures.
- Supports `bytes`, `bytearray`, and `memoryview` buffers; returns `bytes`.
- `shircrypt.BACKEND` reports `"rust"`, `"cryptography"`, or `"pure-python"`.

## Development & Verification Commands
- Run Python tests: `PYTHONPATH=python python3 -m unittest discover -s tests -v`
- Build native Rust extension locally: `maturin develop --release`
- Run benchmarks: `python3 benches/bench_shircrypt.py`
