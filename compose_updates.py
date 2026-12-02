"""Versioned Compose releases. Credentials stay in the project's environment file."""
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

LOG = logging.getLogger("hestia")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*\Z")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]*\Z")


class ComposeError(RuntimeError):
    pass


def validate_targets(targets):
    if not isinstance(targets, list):
        raise ValueError("compose_projects must be a list.")
    names, projects = set(), set()
    for target in targets:
        if not isinstance(target, dict):
            raise ValueError("Compose target must be an object.")
        for key in ("name", "project_name", "directory", "file", "env_file", "version_variable", "compatibility"):
            if not isinstance(target.get(key), str) or not target[key]:
                raise ValueError(f"Compose target requires {key}.")
        if not NAME.fullmatch(target["name"]) or not NAME.fullmatch(target["project_name"]):
            raise ValueError("Invalid Compose project name.")
        if target["name"] in names or target["project_name"] in projects:
            raise ValueError("Duplicate Compose project.")
        names.add(target["name"])
        projects.add(target["project_name"])
        if not ENV_NAME.fullmatch(target["version_variable"]):
            raise ValueError("Invalid Compose version variable.")
        if not Path(target["directory"]).is_absolute():
            raise ValueError("Compose directory must be absolute.")
        directory = Path(target["directory"]).resolve()
        for key in ("file", "env_file"):
            path = (directory / target[key]).resolve()
            if path == directory or not path.is_relative_to(directory):
                raise ValueError("Compose files must stay inside their project directory.")
        services = target.get("services")
        if not isinstance(services, dict) or not services:
            raise ValueError("Compose services must map service names to channel images.")
        for name, image in services.items():
            if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(image, str) or not re.fullmatch(r"[a-z0-9][a-z0-9./_-]*:[a-zA-Z0-9_.-]+", image):
                raise ValueError("Invalid service or channel image reference.")


def env_path(target):
    return Path(target["directory"]) / target["env_file"]


def version_line(target, content):
    pattern = re.compile(r"^" + re.escape(target["version_variable"]) + r"=([^\r\n]*)$", re.M)
    matches = list(pattern.finditer(content))
    if len(matches) != 1:
        raise ComposeError("The version variable must occur exactly once in the environment file.")
    value = matches[0].group(1).strip().strip("'\"")
    if not VERSION.fullmatch(value):
        raise ComposeError("The configured version must be MAJOR.MINOR.PATCH.")
    return pattern, value


def current_version(target):
    return version_line(target, env_path(target).read_text(encoding="utf-8"))[1]


def config_hash(target):
    content = env_path(target).read_text(encoding="utf-8")
    pattern, _ = version_line(target, content)
    # Permit our own version change, while detecting other edits during an update.
    canonical = pattern.sub(target["version_variable"] + "=<managed>", content)
    source = (Path(target["directory"]) / target["file"]).read_bytes()
    return hashlib.sha256(source + b"\0" + canonical.encode()).hexdigest()


def save_version(target, version):
    path = env_path(target)
    original = path.read_text(encoding="utf-8")
    pattern, _ = version_line(target, original)
    content = pattern.sub(target["version_variable"] + "=" + version, original)
    descriptor, temporary = tempfile.mkstemp(prefix=".hestia-env-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, path.stat().st_mode & 0o777)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def run_compose(target, arguments, timeout, override=None, version=None):
    executable = shutil.which("docker") or ("/snap/bin/docker" if Path("/snap/bin/docker").exists() else None)
    if not executable:
        raise ComposeError("Docker CLI with Compose v2 is required.")
    command = [executable, "compose", "--project-directory", target["directory"],
               "--project-name", target["project_name"], "--env-file", str(env_path(target)),
               "-f", str(Path(target["directory"]) / target["file"])]
    if override:
        command += ["-f", str(override)]
    environment = os.environ.copy()
    environment.pop("COMPOSE_PROFILES", None)
    if version:
        environment[target["version_variable"]] = version
    else:
        environment.pop(target["version_variable"], None)
    try:
        result = subprocess.run(command + arguments, cwd=target["directory"], env=environment,
                                capture_output=True, text=True, encoding="utf-8", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ComposeError("Docker Compose timed out; recovery is required.") from None
    if result.returncode:
        # Compose can print interpolated secrets: never forward its output to logs.
        raise ComposeError(f"Docker Compose {arguments[0]} failed (exit {result.returncode}); inspect the project locally.")
    return result.stdout


def containers_for(client, target):
    result = {}
    for service in target["services"]:
        matches = client.containers.list(all=True, filters={"label": [
            "com.docker.compose.project=" + target["project_name"],
            "com.docker.compose.service=" + service,
            "com.docker.compose.oneoff=False",
        ]})
        if len(matches) != 1:
            raise ComposeError(f"{service}: expected one existing Compose container; no update performed.")
        result[service] = matches[0]
    return result


def healthy(containers, images=None):
    for service, container in containers.items():
        container.reload()
        state = container.attrs["State"]
        if not state.get("Running") or state.get("Restarting") or state.get("Health", {}).get("Status") != "healthy":
            raise ComposeError(f"{service}: container must be running and healthy.")
        if images and container.image.id != images[service]:
            raise ComposeError(f"{service}: unexpected image after Compose update.")


def compose_model(target, version=None):
    return json.loads(run_compose(target, ["config", "--format", "json"], 30, version=version))


def validate_model(target, model, version):
    for service, channel in target["services"].items():
        config = model.get("services", {}).get(service, {})
        expected = channel.rsplit(":", 1)[0] + ":" + version
        if config.get("image") != expected or config.get("profiles"):
            raise ComposeError(f"{service}: Compose must use the configured version variable and repository.")
        health = config.get("healthcheck", {})
        if health.get("disable") or not health.get("test") or health["test"][0] == "NONE":
            raise ComposeError(f"{service}: an explicit Compose healthcheck is required.")
        for mount in config.get("volumes", []):
            if mount.get("type") == "volume" and not mount.get("source"):
                raise ComposeError("Anonymous Compose volumes are not supported for automatic updates.")


def release_images(client, target):
    images, versions, revisions, compatibility = {}, set(), set(), set()
    for service, reference in target["services"].items():
        image = client.images.pull(reference)
        labels = image.attrs.get("Config", {}).get("Labels") or {}
        versions.add(labels.get("org.opencontainers.image.version"))
        revisions.add(labels.get("org.opencontainers.image.revision"))
        compatibility.add(labels.get("io.hestia.compatibility"))
        images[service] = image.id
    if len(versions) != 1 or len(revisions) != 1 or None in revisions or "" in revisions:
        raise ComposeError("Channel images do not yet belong to the same release; waiting.")
    version = versions.pop()
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ComposeError("Channel images lack a valid release version.")
    if compatibility != {target["compatibility"]}:
        raise ComposeError("Database compatibility changed; manual migration/review is required.")
    # Check immutable version tags resolve to the exact channel images pulled above.
    for service, channel in target["services"].items():
        if client.images.pull(channel.rsplit(":", 1)[0] + ":" + version).id != images[service]:
            raise ComposeError("Version and channel image differ; waiting for complete publication.")
    return version, images


def apply_images(target, images, version, timeout, stop_timeout, directory):
    path = Path(directory) / "compose-images.json"
    path.write_text(json.dumps({"services": {name: {"image": image} for name, image in images.items()}}), encoding="utf-8")
    run_compose(target, ["up", "-d", "--no-build", "--pull", "never", "--no-deps", "--wait",
                        "--wait-timeout", str(int(timeout)), "--timeout", str(int(stop_timeout)), *images],
                timeout + stop_timeout + 60, override=path.resolve(), version=version)


def recover(client, state, timeout, stop_timeout):
    transaction = state.data.get("compose_transaction")
    if not transaction:
        return
    target = transaction["target"]
    if transaction["phase"] == "committed":
        state.data["compose_transaction"] = None
        state.save()
        return
    if config_hash(target) != transaction["config_hash"]:
        raise ComposeError("Compose configuration changed during the update; recovery paused for manual review.")
    apply_images(target, transaction["old_images"], transaction["old_version"], timeout, stop_timeout, state.directory)
    healthy(containers_for(client, target), transaction["old_images"])
    save_version(target, transaction["old_version"])
    state.data.setdefault("failed_compose", {})[target["name"]] = transaction["new_images"]
    state.data["compose_transaction"] = None
    state.save()
    LOG.warning("%s: previous Compose images restored. Database and volumes were not restored or deleted.", target["name"])


def check_target(client, target, state, timeout, stop_timeout, dry_run=False, retry_failed=False):
    containers = containers_for(client, target)
    healthy(containers)
    old_version = current_version(target)
    original_hash = config_hash(target)
    validate_model(target, compose_model(target), old_version)
    version, images = release_images(client, target)
    old_images = {name: container.image.id for name, container in containers.items()}
    if images == old_images:
        LOG.info("%s: Compose project is up to date (%s).", target["name"], old_version)
        return
    if tuple(map(int, version.split("."))) <= tuple(map(int, old_version.split("."))):
        raise ComposeError("Channel is not a newer version; existing deployment retained.")
    if state.data.get("failed_compose", {}).get(target["name"]) == images and not retry_failed:
        raise ComposeError("This Compose release failed previously; waiting for a new release.")
    validate_model(target, compose_model(target, version), version)
    if dry_run:
        LOG.info("%s: Compose release %s available; dry run, unchanged.", target["name"], version)
        return
    if config_hash(target) != original_hash:
        raise ComposeError("Project configuration changed during preflight; update cancelled.")
    healthy(containers_for(client, target), old_images)
    transaction = {"target": target, "old_version": old_version, "new_version": version,
                   "old_images": old_images, "new_images": images, "config_hash": original_hash,
                   "phase": "prepared"}
    state.data["compose_transaction"] = transaction
    state.save()
    try:
        apply_images(target, images, version, timeout, stop_timeout, state.directory)
        healthy(containers_for(client, target), images)
        if config_hash(target) != original_hash:
            raise ComposeError("Configuration changed during update; manual recovery required.")
        save_version(target, version)
        transaction["phase"] = "committed"
        state.data.setdefault("failed_compose", {}).pop(target["name"], None)
        try:
            state.save()
        except Exception:
            transaction["phase"] = "prepared"
            raise
    except Exception:
        LOG.warning("%s: Compose update failed; attempting image rollback.", target["name"])
        recover(client, state, timeout, stop_timeout)
        raise
    recover(client, state, timeout, stop_timeout)
    LOG.info("%s: all Compose services healthy on %s.", target["name"], version)
