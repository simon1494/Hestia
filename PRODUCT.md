# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

A single owner administering their existing Docker applications on a private server. The interface provides day-to-day operation without editing the monitor's code.

## Product Purpose

Hestia checks for new images and coordinates updates of existing standalone containers and Docker Compose projects. Success means the owner can understand current health, review available updates, control automation, and recover from failures with clear limits.

## Operating Context

The web interface runs alongside the existing Python monitor and Docker SDK in the same process. Manual actions enter a queue and share the monitor's lock; there is no second independent updater. The default listener is `127.0.0.1:8092`, exposed privately through Tailscale Serve. Hestia has no independent login: access is controlled by the tailnet. Public Internet access and Funnel are outside its intended deployment.

## Capabilities and Constraints

- Register and configure existing standalone containers or selected services in existing Compose deployments.
- Check images manually, review and confirm an update, retry a failed image, or recover a pending operation.
- Pause automatic updates globally or per project. A pause does not stop containers or cancel an operation already underway; manual actions remain available.
- Save project settings and global monitor timings with configuration backups.
- Validate health and compatibility, coordinate Compose service versions, and attempt recovery to previous images after failure.
- Image recovery does not restore databases, volumes, or files and does not undo migrations. Database backups and migrations remain the owner's responsibility.
- Compose files remain the deployment definition. Hestia does not build images, create new deployments, rewrite Compose, or replace application publishing workflows.
- Read activity and operational logs, with a complete help page covering setup, usage, access, recovery, API, CLI, and limitations.

## Brand Commitments

The name refers to Hestia, goddess of the hearth. The user approved the existing prototype structure and a warm red, terracotta, and cream identity with light and dark themes. The interface uses direct Spanish copy appropriate to its owner.

## Evidence on Hand

`web/index.html`, `web/docs.html`, and `web/styles.css` contain the implemented interface, help content, and visual system. `DESIGN.md` records that actual system. Current operating behavior and constraints are explained in the help page; do not invent deployment guarantees or database recovery capabilities.

## Product Principles

- Keep operation understandable to the owner, including what is running and what an action will change.
- Coordinate manual and automatic work through one monitor.
- Make automation explicit and reversible through pause controls.
- Describe update and recovery limits accurately.
- Keep administration private and preserve deployment configuration ownership.
