---
title: Show a DNS filter change that AdGuard has not loaded yet on the settings page
slug: show-a-pending-dns-filter-change-on-the-settings-page
blockedBy: []
covers: []
---

## What to build

When the household saves something that changes curfew's DNS filter list (an "always allowed" site, a block list, a restriction window boundary), the settings page currently says "saved" even if AdGuard has not loaded the new list. AdGuard loading it can be held back for a long time: the daemon's memory guard refuses the filter-list refresh while the router cannot afford AdGuard's engine rebuild (the 2026-08-08 OOM). The daemon now retries every pass and logs when it finally applies, but the page tells the household nothing, so "I added it and it is still blocked" looks like a curfew bug.

Make the pending state visible where the household made the change. On the settings page (the restrictions / always-allowed area), when the DNS refinement layer has a filter change AdGuard has not loaded, show a plain-language notice: the change is saved in curfew, it is NOT yet in effect, why (the deferral reason the memory guard gives), since when, and that curfew applies it automatically once the router has room. When the change is applied the notice goes away. When AdGuard is off (no DNS manager), nothing is shown.

Background, from the fix that made the retry work: the DNS Manager keeps two list texts, what it serves and what AdGuard has actually loaded (`published`), plus when the waiting change was first deferred. The last pass's `Report.Deferred` carries the reason. Nothing in the web UI reads any of this today; the daemon wires the Manager into the UI the same way it wires `FilterList` and `Services`.

## Acceptance criteria

- [ ] The DNS Manager exposes the pending state (pending or not, reason, since when) as a small read method, derived from its own bookkeeping, not re-computed by the UI
- [ ] The settings page shows the notice while a change is pending and does not show it once the change is applied or when the AdGuard layer is off
- [ ] Saving an always-allowed site while the router is short of memory shows the notice on the page the save redirects to, rather than only "saved"
- [ ] The notice says the change is saved but not in effect, gives the reason and how long it has waited, and says no action is needed (it applies itself); it does not tell the household to restart anything
- [ ] Tests: a Manager test that pending is reported while the memory guard defers and cleared once it applies; an httpui test that the page renders the notice from a fake pending state and omits it when there is none (mirror the existing httpui tests and the `switchableMemory` fake in the dnspolicy tests)

## Blocked by

- None. Can start immediately.

## Prompt

> Goal: make the curfew settings page say when a saved DNS filter change (always-allowed sites, block lists, restriction windows) has NOT yet reached AdGuard, instead of only "saved".
>
> Context: curfew-daemon runs on an OpenWrt router. Its DNS refinement layer (`internal/dnspolicy`, the `Manager`) serves a filter list over HTTP that AdGuard Home fetches. Every list change needs AdGuard to re-fetch it, which rebuilds AdGuard's whole filtering engine; on a small router that OOM-killed AdGuard once, so a memory guard (`Headroom`, `Reconcile`) defers the refresh when memory is short and sets `Report.Deferred` to the reason. The Manager tracks `served` (what it hands AdGuard) separately from `published` (what AdGuard has actually loaded) and `deferredSince`, and retries every pass until the change applies. Read the Manager and `Reconcile` before starting.
>
> Build: a read method on the Manager returning the pending state (pending, reason, since), wired into the web UI the way `FilterList` and `Services` are wired in the daemon's main; and a notice on the settings page (the restrictions / always-allowed area in `internal/httpui`) rendered from it. No notice when the AdGuard layer is off. Fail open: a failure to read the state must never break the page.
>
> Tests at two seams: the Manager (drive `reconcileAdGuard` with a Headroom that is short then roomy, like the existing deferral test) and the httpui handler with a fake pending state. Write in the repo's voice: plain language for the household, no em dashes.
>
> FIRST, check this task against current reality (it is a launch snapshot and may have DRIFTED): does it still match the code, the relevant ADRs in `docs/adr/`, and the tasks in `work/tasks/done/`? If the Manager's bookkeeping landed differently than described, route the task to needs-attention with the discrepancy instead of building on a stale premise.
>
> RECORD non-obvious in-scope decisions you make while building (for example where exactly the notice lives, or whether it also appears on the main page), durably and linked from the done record: an ADR in `docs/adr/` if it meets the ADR gate, otherwise a `## Decisions` block in the done record or a comment at the choice site.
