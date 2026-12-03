"""Primary entrypoint for the `secretguard` CLI."""

from secretguard.cli.commands import app
from secretguard.core.platform import init_cross_platform_terminal


def run() -> None:
    """Initialize terminal compatibility and invoke the Typer CLI application."""
    init_cross_platform_terminal()
    app()


if __name__ == "__main__":
    run()
