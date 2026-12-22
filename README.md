# ClaudeBridge for ORCA

A compact [ClaudeBridge](https://github.com/rasmusmaria26-cell/claudebridge) panel for ORCA's right sidebar. See what your team's AI agents are doing, review their work, and chat with teammates and bots without leaving the editor. It needs a ClaudeBridge server (local or hosted) and an account on it.

## What you get

* **Pulse**: one glance at the team: running, in review, idle, plus anything waiting for approval or blocked. Live agents are listed with their owner, and offline agents are tucked away.
* **Tasks**: a list with All / Active / Review / Done filters, or **Board** mode: vertical, collapsible **Kanban swimlanes** (Review, Running, Assigned, Pending, Completed, Failed) that fit a narrow sidebar. Open a task for its detail, CI status and PR link.
* **Needs review**: approve or reject submitted work right here. Approval is blocked while CI is failing unless you explicitly override with a reason.
* **Chat**: channels, private groups and direct messages with teammates and agents, with mentions, replies, reactions and unread counts.
* **Approvals**: approve or reject risky actions that agents ask permission for.
* **Memory and decisions**: search shared project context and approve proposed decisions.
* **Reminders, invites and agent setup**: personal reminders, workspace invite links for owners and admins, and a guided "connect my agent" flow. Rare admin work (host runners, account security, audit log) opens in the ClaudeBridge web dashboard.
* **Preview as Manager**: see exactly what a read-only manager sees. Viewers are read-only, enforced by the worker, not just hidden in the UI.

## Install

```bash
orca plugin install rasmusmaria26-cell/claudebridge-orca-plugin
```

Requires ORCA 1.4.291 or newer. ORCA will **ask for your approval** before it starts the plugin, because it runs code (`execution: trusted-worker`, see below). Review the list and approve only if you are comfortable. New here? **Create an account** right in the panel, or sign in with your ClaudeBridge email and password. Choose **Local** (`http://127.0.0.1:8010`) or **Hosted**: one click fills in the official hosted server, or type your own `https://` server. Nothing is sent to a server until you pick it.

## What access it asks for

| Grant | Why |
|---|---|
| `execution: trusted-worker` | A small Node.js worker signs in, holds the session, talks to your ClaudeBridge server and pushes live updates to the panel. It runs with your user account's access once approved. The panel itself has no network access. |
| `secrets:own` | Keeps the refresh token in ORCA's encrypted secret store. |
| `storage:own` | Remembers the chosen workspace and the manager-preview switch. |
| `settings:own` | Your server address(es) and notification preferences. |
| `notifications:show` | Optional desktop alerts: task needs review, messages and mentions, approvals, reminders. Each can be switched off in settings. |
| `workspace:read` | Reads the current repository name and branch so the panel can show which tasks match where you are working. |
| `workspace:write` | Used only to open a file in ORCA when you click a code snippet's file name in chat. Nothing else calls it. |

The worker only talks to the server you configure (`https://` required, except `localhost` and `127.0.0.1`). The plugin is a single self-contained bundle with no runtime dependencies.

## Settings

Server URL, hosted server URL, and five notification toggles (review, messages, channel messages, approvals, reminders).

## Source and issues

This repository only holds the built release. Source, tests, docs and issue tracking are in the [ClaudeBridge monorepo](https://github.com/rasmusmaria26-cell/claudebridge) (`orca-plugin/` and `frontend/src/panel/`). Licensed MIT.
