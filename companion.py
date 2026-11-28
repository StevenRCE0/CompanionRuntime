#!/usr/bin/env python3
"""KT Companion — the unified plugin runtime app.

One app the user installs; plugins are installed BY THE USER into a user-owned
directory and supervised here. The companion is deliberately a thin shell —
"easy to access, cleanly separated from the KTSDK": heavy dependencies
(browsers, ML runtimes, …) stay here, and the SDK only ever sees KTPP over its
socket.

Topology: the companion OWNS the one KTPP socket (companion_server.py) and
relays between plugins and the KeepTalking apps attached to it. The socket is
reachable by this user alone, so whoever connects is trusted; a plugin is known
by its name, an app by the node each of its messages names.

Process model: every plugin runs as a CHILD PROCESS on its own interpreter,
using its own venv when it declares dependencies (`requires=[…]`). The
companion provisions those venvs and spawns and restarts the children, which
connect back to its socket.

The runtime itself needs Python ≥ 3.10 with grpcio (the SDK's one dependency).
`--runtime-python` sets that up — a venv for the companion, built from the
first modern interpreter found — and prints its interpreter, which the
Companion app then runs this file with. Everything else here (--list,
--describe, --provision) runs on any Python 3.9+, standard library only.

Usage:
    python3 companion.py [--socket <path>]   (default: KT_PLUGIN_SOCKET, else the app group)
        [--list|--describe|--provision [name]|--runtime-python]

Plugins are python modules exposing `make_plugin() -> Plugin`, loaded from
`~/Library/Application Support/KeepTalkingCompanion/Plugins`
(`KT_COMPANION_PLUGINS` to override; `--install <path>` copies one in). The
Companion app installs them there from ports repositories. The runtime ships
none of its own. A
plugin is either a single module or a ports-repo folder — `manifest.json` plus
its entry module, which declares itself with `Plugin.from_manifest`. Their
top-level imports must be dependency-free (see plugin_host.py).
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import os
import signal
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from keeptalking_plugin import (  # noqa: E402
    SYSTEM_PERMISSIONS,
    Plugin,
    default_socket_path,
)

COMPANION_VERSION = "0.1.0"
PERMISSIONS_MARKER = "@kt-companion permissions"
PLUGIN_HOST = HERE / "plugin_host.py"


def user_plugins_dir() -> Path:
    """Where plugins live — installed from ports repositories by the
    Companion app, or added by hand. Outside the app bundle, so an app update
    never clobbers them."""
    override = os.environ.get("KT_COMPANION_PLUGINS")
    path = Path(override) if override else (
        Path.home() / "Library" / "Application Support"
        / "KeepTalkingCompanion" / "Plugins"
    )
    path.mkdir(parents=True, exist_ok=True)
    return path


def plugin_search_paths() -> list[Path]:
    """The runtime ships no plugins of its own; they all come from here."""
    return [user_plugins_dir()]


def plugin_modules(directory: Path) -> list[Path]:
    """The plugin modules in one directory: single-file plugins, and each
    folder plugin's entry (named by its manifest, `plugin.py` by default)."""
    modules = []
    for path in sorted(directory.iterdir()):
        if path.name.startswith(("_", ".")):
            continue
        if path.is_file() and path.suffix == ".py":
            modules.append(path)
        elif (path / "manifest.json").is_file():
            try:
                entry = json.loads((path / "manifest.json").read_text()).get("entry", "plugin.py")
            except ValueError as error:
                print(f"[KT Companion] unreadable manifest in {path.name}: {error}")
                continue
            modules.append(path / entry)
    return modules


def load_plugin(module_path: Path) -> Plugin:
    """Imports a plugin module and builds its plugin. Shared with
    plugin_host.py, so the companion and the child agree on what loads."""
    name = f"kt_plugins.{module_path.parent.name}.{module_path.stem}"
    spec = importlib.util.spec_from_file_location(name, module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plugin = module.make_plugin()
    plugin.check_manifest()
    return plugin


def port_origin(module_path: Path) -> dict | None:
    """Where a folder plugin was installed from — the ports repo, slug,
    version and folder hash the Companion app recorded at install."""
    try:
        return json.loads((module_path.parent / ".kt-port.json").read_text())
    except (OSError, ValueError):
        return None


def discover_plugins(directories: list[Path]) -> list[tuple[Plugin, Path]]:
    """Imports each plugin module *in the companion's interpreter* purely to
    read its declaration — handlers only ever run in the child process. The
    first plugin with a given name wins."""
    found: list[tuple[Plugin, Path]] = []
    seen: set[str] = set()
    for directory in directories:
        if not directory.exists():
            continue
        for path in plugin_modules(directory):
            try:
                plugin = load_plugin(path)
            except Exception as error:
                print(f"[KT Companion] failed to load plugin {path}: {error}")
                continue
            if plugin.info["name"] in seen:
                print(f"[KT Companion] skipping {path}: {plugin.info['name']} is already loaded")
                continue
            seen.add(plugin.info["name"])
            found.append((plugin, path))
    return found


async def supervise_plugin(
    plugin: Plugin, module_path: Path, socket_path: str
) -> None:
    """Runs one plugin child process forever, restarting with backoff."""
    name = plugin.info["name"]
    backoff = 1.0
    while True:
        argv = [
            plugin.interpreter,
            str(PLUGIN_HOST),
            "--module", str(module_path),
            "--socket", socket_path,
        ]
        process = await asyncio.create_subprocess_exec(
            *argv,
            # Never written: held open so the child sees EOF when we die.
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1"},
        )
        print(f"[KT Companion] {name} started (pid {process.pid}, {plugin.interpreter})")

        async def pump() -> None:
            assert process.stdout
            async for line in process.stdout:
                print(line.decode(errors="replace").rstrip())

        started = asyncio.get_running_loop().time()
        await pump()
        code = await process.wait()
        # A child that ran healthily resets the ladder: escalated backoff is
        # for crash LOOPS, not for a restart after hours of uptime.
        if asyncio.get_running_loop().time() - started > 10.0:
            backoff = 1.0
        print(f"[KT Companion] {name} exited ({code}); restarting in {backoff:.0f}s")
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 30.0)


def stdin_is_pipe() -> bool:
    mode = os.fstat(0).st_mode
    return stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)


async def stdin_commands(broker) -> None:
    """NDJSON commands from the Companion macOS app on stdin."""
    if not stdin_is_pipe():
        return
    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader()
    try:
        await loop.connect_read_pipe(
            lambda: asyncio.StreamReaderProtocol(reader), sys.stdin
        )
    except OSError as error:
        print(f"[KT Companion] stdin commands unavailable ({error}); skipping")
        return
    while True:
        line = await reader.readline()
        if not line:
            # EOF on the app's pipe means the app is gone (quit, crash, or
            # Xcode's SIGKILL). Exiting closes each child's stdin pipe in turn,
            # so the whole tree follows.
            if stat.S_ISFIFO(os.fstat(0).st_mode):
                os._exit(0)
            break
        try:
            cmd = json.loads(line)
        except json.JSONDecodeError:
            continue
        if cmd.get("cmd") == "openAddAction":
            asyncio.ensure_future(broker.open_add_action(
                cmd.get("kindName"), cmd.get("pluginName"), cmd.get("nodeID")))
        elif cmd.get("cmd") == "chooseIdentity":
            broker.choose(cmd.get("token", ""), cmd.get("nodeID"))
        elif cmd.get("cmd") == "permissions":
            broker.set_missing_permissions(cmd.get("missing") or [])


def registered_permissions(plugins: list[tuple[Plugin, Path]]) -> list[dict]:
    users: dict = {}
    for plugin, _ in plugins:
        for entry in plugin.permissions:
            users.setdefault(entry["id"], []).append({
                "plugin": plugin.info["name"],
                "reason": entry.get("reason", ""),
                "required": bool(entry.get("required", True)),
            })
    return [
        {**spec, "plugins": users[permission_id]}
        for permission_id, spec in SYSTEM_PERMISSIONS.items()
        if permission_id in users
    ]


def runtime_plugin() -> Plugin:
    """The runtime's own venv (Python >= 3.10 + grpcio), set up by
    `--runtime-python`; its name keeps the venv where earlier builds put it."""
    return Plugin(name="KT Companion", vendor="keeptalking.dev", version=COMPANION_VERSION)


async def run(socket_path: str, plugins: list[tuple[Plugin, Path]]) -> None:
    from companion_server import Broker

    broker = Broker(has_ui=stdin_is_pipe())
    broker.required_permissions = {
        plugin.info["name"]: [e["id"] for e in plugin.permissions if e.get("required", True)]
        for plugin, _ in plugins
    }
    perms = registered_permissions(plugins)
    if not broker.has_ui or not perms:
        broker.permissions_synced.set()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)

    # Start reading stdin commands and announce declared permissions before
    # opening the socket so the Companion app can push missing permissions
    # before the first call arrives.
    tasks = [asyncio.ensure_future(stdin_commands(broker))]
    print(PERMISSIONS_MARKER + " " + json.dumps({"permissions": perms}), flush=True)
    await broker.start(socket_path)
    for plugin, module_path in plugins:
        # A venv whose requirement set changed (an SDK or plugin update)
        # re-provisions on its own: the user installed this plugin already,
        # and running it on the wrong interpreter would only fail later.
        if plugin.requires and plugin.venv_python.exists() and not plugin.is_provisioned:
            print(f"[KT Companion] {plugin.info['name']}: requirements changed; updating its venv")
            await asyncio.to_thread(plugin.provision)
        if plugin.requires and not plugin.is_provisioned:
            print(
                f"[KT Companion] {plugin.info['name']}: dependencies not installed "
                f"— run `companion.py --provision {plugin.info['name']}` "
                f"(falling back to the runtime interpreter)"
            )
        tasks.append(asyncio.ensure_future(supervise_plugin(plugin, module_path, socket_path)))

    await stop.wait()
    await broker.shutdown()
    for task in tasks:
        task.cancel()


def main() -> None:
    # Supervisor output is a live log for the Companion app's panel; without
    # line buffering it would sit in a pipe buffer until exit.
    sys.stdout.reconfigure(line_buffering=True)

    parser = argparse.ArgumentParser(description="KT Companion plugin runtime")
    parser.add_argument("--socket", default=os.environ.get("KT_PLUGIN_SOCKET"))
    parser.add_argument("--list", action="store_true", help="list plugins and exit")
    parser.add_argument(
        "--describe", action="store_true",
        help="print plugins + config schemas as JSON and exit (Companion app contract)",
    )
    parser.add_argument(
        "--install", metavar="PATH",
        help="copy a plugin module or folder into the user plugins directory",
    )
    parser.add_argument(
        "--provision", nargs="?", const="*", metavar="NAME",
        help="create venvs and install dependencies (all plugins, or one by name)",
    )
    parser.add_argument(
        "--runtime-python", action="store_true",
        help="set up the runtime's own venv (Python >= 3.10 + grpcio) and print its interpreter",
    )
    args = parser.parse_args()

    if args.runtime_python:
        # Progress goes to stderr; stdout carries only the interpreter path.
        companion = runtime_plugin()
        if not companion.is_provisioned and not companion.provision(
            log=lambda line: print(line, file=sys.stderr, flush=True)
        ):
            raise SystemExit(1)
        print(companion.interpreter)
        return

    if args.install:
        import shutil

        source = Path(args.install).expanduser().resolve()
        destination = user_plugins_dir() / source.name
        if source.is_dir() and (source / "manifest.json").is_file():
            shutil.copytree(source, destination, dirs_exist_ok=True)
        elif source.is_file():
            shutil.copy2(source, destination)
        else:
            print(f"[KT Companion] no such plugin module or folder: {source}")
            raise SystemExit(1)
        print(f"[KT Companion] installed {source.name} → {destination}")
        return

    plugins = discover_plugins(plugin_search_paths())

    if args.describe:
        print(json.dumps(
            {
                "companionVersion": COMPANION_VERSION,
                "userPluginsDirectory": str(user_plugins_dir()),
                "plugins": [
                    {
                        **plugin.describe(),
                        "source": "repository" if port_origin(path) else "user",
                        "port": port_origin(path),
                        "modulePath": str(path),
                    }
                    for plugin, path in plugins
                ],
            },
            indent=2,
        ))
        return

    if args.provision:
        targets = [
            plugin for plugin, _ in plugins
            if args.provision == "*" or plugin.info["name"] == args.provision
        ]
        if not targets:
            print(f"[KT Companion] no plugin named {args.provision!r}")
            raise SystemExit(1)
        ok = all(plugin.provision() for plugin in targets)
        raise SystemExit(0 if ok else 1)

    print(f"[KT Companion] v{COMPANION_VERSION} — {len(plugins)} plugin(s)")
    for plugin, _ in plugins:
        kinds = ", ".join(plugin.kinds) or "no kinds"
        deps = ""
        if plugin.requires:
            deps = " [deps: {}]".format(
                "ready" if plugin.is_provisioned else "not installed")
        print(f"  - {plugin.info['name']} v{plugin.info['version']}: {kinds}{deps}")
    if args.list:
        return

    asyncio.run(run(args.socket or default_socket_path(), plugins))


if __name__ == "__main__":
    main()
