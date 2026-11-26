---
title: A filter-list refresh deferred by the memory guard is never retried, so an always-allowed site stays blocked
type: observation
status: spotted
spotted: 2026-11-25
slug: a-deferred-filter-list-refresh-is-never-retried
source: 'live router 192.168.1.1, read-only over ssh on 2026-11-25 ~18:33 GMT (logread, AdGuard yaml, data/filters, querylog); code at 80f0dc2'
---

## What was seen

The household added `fcm.googleapis.com` to "Always allow these sites" (needed for Web Push: a dev push server on a laptop could not reach Google's push endpoint). Half an hour later the name was still blocked for every device.

- curfew logged the save and a pass with the new list, but no refresh:
  - `18:22:32 INFO "allowed domains saved" count=16`
  - `18:22:52 INFO "AdGuard restrictions updated" ... list_changed=true list_registered=false refreshed=false`
  - `18:22:52 WARN "a DNS filter change was NOT applied to AdGuard" why="AdGuard is holding 433 MB and only 405 MB is available ..."`
- curfew's served list (`http://192.168.1.1:8080/curfew-filter.txt`) DOES contain `@@||fcm.googleapis.com^`.
- AdGuard's cached copy of that list (`/opt/AdGuardHome/data/filters/1786170369.txt`, mtime 09:15:43 UTC, 37 lines) does NOT: it predates the save.
- AdGuard's query log for `fcm.googleapis.com` from 192.168.1.221 at 18:27:20: blocked by `||fcm.googleapis.com^` in filter list 1786170370 (blocklistproject "Ads").
- No later pass logged a refresh or another deferral: later passes report nothing for the list at all.

## Why it is not retried (from the code at 80f0dc2)

`internal/dnspolicy/manager.go`, the pass:

```go
changed := desired.FilterList != m.served
m.served = desired.FilterList
...
report, err := Reconcile(m.api, desired, m.listURL, changed, m.mem)
```

`m.served` is set to the new list BEFORE `Reconcile` runs. When `Reconcile` then defers the refresh (`internal/dnspolicy/dnspolicy.go`, `mem.Short()` sets `report.Deferred` and returns without refreshing), the next pass computes `changed == false` and never asks again. The deferral is permanent until something else changes the list (a restriction window opening or closing, another settings change) or AdGuard's own 24 h update interval re-fetches it. The WARN's `effect` text ("as curfew last managed to publish them") is accurate, but nothing recovers.

## Why it matters

An always-allowed site, or a restriction window boundary, can silently fail to apply for up to 24 h, while the UI says "saved" and the served list looks right. The guard itself is correct (the 2026-08-08 OOM); only the bookkeeping loses the pending change.

## Possible fix (not decided)

Track what AdGuard has actually LOADED rather than what was computed: only advance `m.served` (or a separate `published`) when `Reconcile` refreshed or registered the list, so a deferred change stays `changed` on the next pass and is retried once memory allows; and surface "a filter change is pending" in the settings UI. A test: a fake `Headroom` short on the first pass and fine on the second must yield a refresh on the second.

Nothing on the router was changed while investigating.

## Update 2026-11-26

This note was first written uncommitted on 2026-11-25. By the next day the main checkout held, uncommitted and from another hand, a fix in `internal/dnspolicy/` (`dnspolicy.go`, `manager.go`, `dnspolicy_test.go`: the daemon retries every pass) and a backlog task `work/tasks/backlog/show-a-pending-dns-filter-change-on-the-settings-page.md` for the UI half. Those files are left as they were; this note is committed on its own so the signal is not lost if that work is dropped. Delete it once the fix and the task are committed and carry its content.
