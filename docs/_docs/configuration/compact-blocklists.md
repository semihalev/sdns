---
layout: doc
title: Compact blocklists
category: Configuration
order: 6
description: Use a persistent, disk-backed index for large blocklists on Linux and Darwin.
---

Compact mode keeps feed and local-file rules in memory-mapped files rather than
a Go map. It is intended for large lists on routers and single-board computers
with limited RAM and flash write endurance. Keep the default map for small
lists or if you do not want to manage a persistent index. Configured entries
and the whitelist stay in memory. API edits are journaled and folded into the
disk-backed store; edits not yet folded are also kept in memory.

In a measured example with 1,071,767 names from two feeds, the base index
used 6.5 MiB in 138 files (6.8 MiB rounded to 4 KiB pages), down from
24.4 MiB of pages in the previous format. This is the index alone, not
sdns’s total RAM use. Name lengths, shared suffixes, overlapping feeds and
pending updates all affect the size.

```toml
blocklist_compact = true
# blocklist_compact_dir = "/var/lib/sdns/blocklist-compact"
# blocklist_refresh_interval = "24h"
# blocklist_checkpoint_window = "24h"
# blocklist_build_memory = "auto"
```

## Settings and storage

| Key | Default | Meaning |
|---|---|---|
| `blocklist_compact` | `false` | Enables compact storage. Supported on Linux and Darwin; enabling it on other platforms stops startup. |
| `blocklist_compact_dir` | `""` | Empty or omitted uses `<directory>/blocklist-compact`. |
| `blocklist_refresh_interval` | `"0s"` | `"0s"` limits refresh to startup. A positive value must be at least `"1m"` and sets the wait between passes. A startup pass in which no feed answers or a download breaks off is retried a few times over about a minute. There is no periodic pass without remote URLs. |
| `blocklist_checkpoint_window` | `"24h"` when enabled | sdns starts saving the first downloaded names right away. This delay applies to later changes. Set `"0s"` for no delay. |
| `blocklist_build_memory` | `"auto"` | RAM for sorted names during a build. `"auto"` uses up to 64 MiB. Set `"0"` to use temporary files or choose a whole number from `"1MiB"` to `"1024MiB"`. |

Both durations must be nonnegative, and positive values require compact mode.
A positive memory limit also requires compact mode.
Restart to change any of these settings or the feed URLs.

Use a writable directory on persistent storage such as flash, not tmpfs.
Keep it separate from `blocklistdir`: neither directory may contain the other.
`sdns -t` checks directory overlap by filesystem identity, including aliases of
existing directories. Startup checks again after creating the state directory,
before creating the lock or policy files.
Only one sdns process may use the directory; it holds an exclusive lock.
Allow disk space for the active policy, the last durable checkpoint, a
replacement and temporary sort or diff files.

On first startup with a version 4 checkpoint (sdns 1.9.3), sdns converts it
to version 5 without downloading feeds. It keeps the old files until the new
checkpoint is saved. Make sure both versions and temporary files can fit at
once. If memory or storage is insufficient, free resources and restart. Back
up the whole directory before upgrading if you may need to downgrade; older
versions cannot open the new checkpoint. Other incompatible or invalid
checkpoints stop startup rather than being overwritten.

If feed URLs change, restart to rebuild the checkpoint
while keeping API edits, local rules and cached rules from feeds still
configured. If rebuilding fails, sdns serves the old feed policy and pauses
feed updates until a restart can rebuild the checkpoint.

## Feed and local updates

Up to 61 distinct remote feeds can own rules. Regular files under
`blocklistdir` count as one local owner. Compact mode follows symlinks
to regular files and a symlink used as `blocklistdir` itself. It does not
descend into symlinked subdirectories and skips FIFOs and other non-regular
files, including symlinks to those files. A dangling link anywhere in the tree
or a root that is not a directory fails the scan rather than removing the
current local rules. A rule in more than one source stays in the index until
its last owner drops it.
Lists hold one name per row (`ads.example` or `*.ads.example`) or hosts rows
that start with an IP address (`0.0.0.0 ads.example`). `#` starts a comment.
Adblock, dnsmasq, Unbound and response policy zone (RPZ) syntax is not
supported. sdns skips rows it recognizes as such, malformed rows, Adblock
comments and rows longer than 64 KiB, and logs how many rows were affected. It
rejects a remote feed that has skipped rows and no usable ones.
The compact index accepts names up to 1,024 bytes including the final dot,
which covers escaped DNS names. In a local file, a name that is too long is
skipped without dropping the others in its row.
Files saved by the map backend count as local rules too. Check for old copies
before switching, or they can keep blocking entries that the remote feed has
removed. This includes `*.tmp` downloads that sdns 1.9.4 or older left behind
when it was stopped. Newer versions keep unfinished files in a subfolder that
sdns creates and marks as its own, which compact mode does not read.

First install serves local and configured rules while remote feeds are
downloaded in the background. On later starts sdns opens the checkpoint
without downloading feeds first, checks for local changes, and refreshes
cached feeds in the background. Later passes also check local files.
A `304 Not Modified` response reuses existing rules; a downloaded feed with the
same parsed rules leaves the policy files alone, though HTTP validators may
still be checkpointed. An ordinary change writes a segment and folds part of
the index rather than rewriting the entire base. Larger pending changes can
cause more of the base to be folded. A failed feed keeps its current rules and
HTTP validators; other feeds and local files can still update.
If a feed loses more than half of its rules, sdns keeps the previous list unless
the next pass returns the same reduced rules. A different reduced list starts
confirmation over, as does restarting sdns. With periodic refresh disabled,
sdns checks again after one minute while a confirmation is pending, then waits
twice as long each time, up to an hour.

Feeds are downloaded over HTTP/1.1. A slow download may continue while at least
128 KiB of uncompressed list arrive per second; sdns waits at most 30 seconds
for more data. It refuses a response without a `Content-Length` or chunked
encoding, also with gzip, because a broken connection could look like a
complete list.

The [blocking rules]({{ '/docs/configuration/access-control/' | relative_url }}#blocking-names)
still apply. Configured rules and manual API edits are separate from the feed
and local index. `SIGHUP` adds newly configured `blocklist` entries and replaces
the whitelist. An entry removed from the configuration stays blocked until a
restart, or until you remove it through the API. An API removal suppresses the
exact stored rule, not a surviving parent rule or independently stored child
rules.

## Resource checks

On Linux, memory checks use `MemAvailable` or the tightest remaining memory
under applicable cgroup v2 limits, including ancestors visible through the
cgroup mount, whichever is smaller.
Clean inactive file cache counted against a cgroup limit is treated as available.
If the cgroup mount is absent or is not v2, or permissions prevent probing its
limits, only `MemAvailable` applies.
The checks estimate memory to prepare the update and reopen it later. They do
not cap the process or account for future changes in available RAM. Mapped
pages still use RAM when resident.

For example, with 1.07 million names and 34,000 changes, allow about 25 MiB
of available RAM for a refresh. A first load of that size also needs about
25 MiB. More names, larger changes or older changes still on disk raise
these estimates. The free disk space requirement is separate.

While no feed has stored names, sdns requests each feed at most once per pass.
Normally, sdns stores up to 480,000 distinct names across all feeds as one
update. Larger lists or local changes too large for an update cause sdns to
build the full index.

sdns keeps sorted names in RAM while space allows and writes the rest to
temporary files. Leave `blocklist_build_memory` on `"auto"` unless you need
to save RAM or reduce flash writes. This setting does not limit total sdns
memory or change how often feeds refresh.

Look for `Compact blocklist first load complete` or `Compact blocklist rebuilt`
in the log. `sort_memory_bytes` and `sort_disk_bytes` show how many bytes of
sorted names went to RAM and to temporary files. They are totals, not peak
RAM or all disk writes. If `sort_disk_bytes` is zero, a higher limit won't
help. Otherwise, try a higher limit if you have RAM to spare.

On Linux, the automatic limit depends on available memory. On macOS, it is
64 MiB. A fixed amount replaces the automatic limit. On Linux, sdns still
checks free memory before keeping each part and uses temporary files when
memory is short. On macOS, sdns skips this check. Both systems check disk space.

On later updates, if a delta is too large or does not fit in memory, sdns
can try a streaming rebuild, which can fetch changed feeds again.
If the replacement does not fit, the existing policy stays active. If the
checkpoint itself cannot be opened at startup, sdns does not fall back to an
empty list.

Before staging a candidate, sdns budgets its writes against usable free space
on the compact filesystem, leaving the greater of 32 MiB or 10% of filesystem
capacity (capped at 4 GiB) free, plus room for a checkpoint. The checkpoint
rechecks available space before writing. On Linux the data barrier uses
`syncfs`, which can flush unrelated dirty data on the same filesystem. Darwin
syncs the new files individually.

## Checkpoints and recovery

On first install, sdns saves the initial local rules before serving them.
Startup rebuilds after a change to feed URLs also wait for a checkpoint.

When sdns first stores downloaded names, it starts saving them in the
background without waiting for the checkpoint window. A restart in the
first moments can still lose them.

Later changes can take effect before they are saved. The first unsaved
change, even to feed metadata alone, starts the window. Later changes do
not extend its deadline. The window is not a guarantee that the checkpoint
will finish by then. A recoverable write failure leaves the previous checkpoint
in place. Failed checkpoint writes and API folds each retry after one second,
doubling up to five minutes, independently of the checkpoint window. An
uncertain manifest replacement stops policy writes until restart.

Offline restart verifies the checkpoint's files and rolling key count before
serving. An interruption during publication may leave the previous or the new
complete policy; changes that only went live can be lost. An interrupted
first install with no checkpoint needs only local and configured rules.
Acknowledged API edits are synced to a journal. Refresh or checkpoint
completion, or a growing pending batch, requests a background fold. Startup
replays only unfolded edits, truncates an unterminated final record, and rejects
malformed complete records.
Shutdown does not flush pending feed revisions.

## Switching backends

To enable compact mode, provision the directory, review the local lists, set
`blocklist_compact = true`, and restart. Look for `Compact blocklist policy ready`
and check known blocked, allowed and whitelisted names. Watch for refresh
failures and rebuilds. Checkpoint completion and failure logs include
`active_policy_age` and
`last_durable_policy_age`; an increasing gap can mean changes are serving but
not yet durable.

To switch back, reconcile manual API additions and removals with the map
backend's inputs first; it does not import them from compact storage. Set
`blocklist_compact = false`, remove any positive compact durations and any
positive `blocklist_build_memory` limit, and restart.
The compact directory stays on disk.
