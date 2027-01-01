"""python -m scripts.ai_agent <route|review|gates|redact|health> ..."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
