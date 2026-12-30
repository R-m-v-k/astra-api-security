import argparse
import os
import subprocess
import sys
import time

from mitigation.groq_client import GroqClient, GroqError
from mitigation.mitigate import parse_args, _plan_only, _port_mismatch
from mitigation.prompts import MODEL
from mitigation.remediator import Remediator
from mitigation.source_index import SourceIndex

from mitigation.django_ext import DjangoProjectIndex, DjangoRemediator

MODULES = ["api1", "api2", "api3", "api4", "api5",
           "api6", "api7", "api8", "api9", "api10"]


def _parse_container_flags(argv):
  
    parser = argparse.ArgumentParser(add_help=False)
    group = parser.add_argument_group("container lifecycle")
    group.add_argument("--container", default="",
                       help="container name to rebuild and restart, e.g. "
                            "crapi-workshop")
    group.add_argument("--image", default="",
                       help="image tag to build before restarting; defaults to "
                            "the image the container is already running")
    group.add_argument("--build-dir", default="",
                       help="docker build context; only used together with --image")
    group.add_argument("--container-root", default="/app",
                       help="where --project lives inside the container "
                            "(default /app, as in crAPI's workshop image). "
                            "Patched files are copied there before each restart")
    container, rest = parser.parse_known_args(argv)
    return container, rest


class ContainerRemediator(DjangoRemediator):
   
    def __init__(self, *args, container="", image="", build_dir="",
                 container_root="/app", **kwargs):
        super().__init__(*args, **kwargs)
        self.container = container
        # A rebuilt image is NOT picked up by `docker restart` (the container
        # keeps its original image), so by default patched files are copied
        # into the running container instead. Building happens only on request.
        self.image = image
        self.build_dir = build_dir or self.project.root
        self.container_root = container_root.rstrip("/") or "/app"

    def _sync_into_container(self) -> bool:
        """Copy every file the layer has touched (patched or restored) into the
        container, so the restart runs exactly the code on disk."""
        root = self.project.root
        for patcher in self.all_patchers:
            local = patcher.target_file
            rel = os.path.relpath(local, root)
            if rel.startswith(".."):
                continue
            remote = self.container_root + "/" + rel.replace(os.sep, "/")
            code, output = self._run(f'docker cp "{local}" "{self.container}:{remote}"')
            if code != 0:
                self.say(f"  [docker] copy of {rel} failed (exit {code})")
                self.say("  " + "\n  ".join(output.strip().splitlines()[-4:]))
                return False
            self.say(f"  [docker] copied {rel} -> {self.container}:{remote}")
        return True

    def _image_of(self, container):
        """Read the image tag the container is already running."""
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.Config.Image}}", container],
                capture_output=True, text=True, timeout=60)
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except (subprocess.TimeoutExpired, OSError):
            pass
        return ""

    def restart(self) -> bool:
        if not self.container:
            return super().restart()
        if not self._sync_into_container():
            return False
        # read the start time BEFORE restarting, or the comparison below
        # always sees the same value and wrongly reports "did not restart"
        started = self._started_at()
        if self.image and self.build_dir:
            self.say(f"  [docker] building {self.image} from {self.build_dir}")
            code, output = self._run(
                f'docker build -t "{self.image}" "{self.build_dir}"')
            if code != 0:
                self.say(f"  [docker] build failed (exit {code})")
                self.say("  " + "\n  ".join(output.strip().splitlines()[-8:]))
                return False
        self.say(f"  [docker] restarting {self.container}")
        code, output = self._run(f'docker restart "{self.container}"')
        if code != 0:
            self.say(f"  [docker] restart failed (exit {code})")
            self.say("  " + "\n  ".join(output.strip().splitlines()[-8:]))
            return False


        if not self.wait_healthy():
            return False
        if started:
            now = self._started_at()
            if now and now == started:
                self.say("  [docker] the container did not actually restart; "
                         "results would describe the old image")
                return False
            self.say(f"  [docker] new container up (started {now})")
        return True

    def _started_at(self) -> str:
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format", "{{.State.StartedAt}}",
                 self.container],
                capture_output=True, text=True, timeout=60)
            if result.returncode == 0:
                return result.stdout.strip()
        except (subprocess.TimeoutExpired, OSError):
            pass
        return ""


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    container_args, rest = _parse_container_flags(argv)
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(rest)

    project = None
    if args.project:
        project_root = os.path.abspath(args.project)
        if not os.path.isdir(project_root):
            print(f"  [!] --project not found: {project_root}")
            return 2
        try:
            project = DjangoProjectIndex(project_root, args.urlconf)
        except FileNotFoundError as exc:
            print(f"  [!] {exc}")
            return 2
        print(f"  project index: {project.describe()}")
        source = project_root
    else:
        source = os.path.abspath(args.source)
        if not os.path.isfile(source):
            print(f"  [!] --source not found: {source}")
            return 2
        if os.path.splitext(source)[1] != ".py":
            print("  [!] --source must be a .py file")
            return 2

    modules = (MODULES if "all" in args.modules else list(args.modules))

   
    if container_args.container and args.free_port:
        print("  [!] --free-port cannot be combined with --container. The "
              "container is rebuilt and restarted, and the port in the config "
              "belongs to the gateway, not to the application being patched.")
        return 2

    mismatch = _port_mismatch(args, source)
    if mismatch:
        print(f"  [!] {mismatch}")
        return 2

    client = None
    if not args.plan_only:
        if not args.yes and not sys.stdin.isatty():
            print("  [!] Interactive consent needs a terminal. Re-run with --yes "
                  "to pre-approve, or use --plan-only to preview without "
                  "changing anything.")
            return 2
        try:
            client_options = {}
            if args.api_url:
                client_options["url"] = args.api_url
                client_options["label"] = "api"
            client = GroqClient(model=args.model, timeout=args.api_timeout,
                                max_completion_tokens=args.max_tokens,
                                min_interval=args.pace, key_env=args.key_env,
                                key_file=args.key_file or None,
                                failover_after=args.fallback_after,
                                json_mode=not args.no_json_mode,
                                token_param=args.token_param, **client_options)
            if not args.no_fallback and GroqClient.resolve_key(
                    None, args.fallback_key_env, args.fallback_key_file or None):
                client.fallback = GroqClient(
                    model=args.fallback_model, url=args.fallback_url,
                    timeout=args.api_timeout, max_completion_tokens=args.max_tokens,
                    min_interval=args.pace, key_env=args.fallback_key_env,
                    key_file=args.fallback_key_file or None,
                    json_mode=not args.no_json_mode,
                    token_param="max_tokens", label="fallback")
                print(f"  [i] fallback model {args.fallback_model} is ready")
            elif not args.no_fallback:
                print(f"  [i] no fallback configured; a quota failure mid-run "
                      f"stops cleanly instead of retrying every finding")
        except GroqError as exc:
            print(f"  [!] {exc}")
            return 2

    remediator = ContainerRemediator(
        target=args.target,
        source_file=source,
        modules=modules,
        config=args.config,
        output_dir=args.output,
        health_url=args.health,
        restart_cmd=args.restart_cmd,
        stop_cmd=args.stop_cmd,
        free_port=args.free_port,
        login_settle=args.login_settle,
        dry_run=args.dry_run,
        attempts=max(1, args.attempts),
        passes=max(1, args.passes),
        backup_root=args.backup_root,
        assume_yes=args.yes,
        verbose=not args.quiet,
        client=client,
        patcher=None,
        project=project,
        container=container_args.container,
        image=container_args.image,
        build_dir=(os.path.abspath(container_args.build_dir)
                   if container_args.build_dir else ""),
        container_root=container_args.container_root,
    )

    if args.plan_only:
        return _plan_only(remediator)

    try:
        return remediator.run()
    except KeyboardInterrupt:
        print("\n  Interrupted. Rolling back.")
        remediator.rollback_all()
        return 130


if __name__ == "__main__":
    sys.exit(main())