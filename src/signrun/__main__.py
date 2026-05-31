"""Allow `python -m signrun` to dispatch to the CLI entrypoint."""

from signrun.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
