package dnspolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Headroom answers one question, asked before curfew makes AdGuard rebuild its
// filtering engine: can this router afford it right now?
//
// It exists because the answer was NO on the live router and curfew asked
// anyway. On 2026-08-08 a filter-list change took AdGuard from its resting
// size to 876 MB on a 1010 MB box with no swap, the kernel killed it, and the
// household had no DNS for 88 seconds. A rebuild holds the old engine and the
// new one at the same time, so its cost is roughly a second copy of what
// AdGuard already has resident, and that is a number the router can be asked
// for BEFORE the write rather than discovered by being killed.
//
// This is the fail-open half of the package's contract, applied to itself: a
// DNS refinement that cannot be applied safely is reported and skipped, never
// taken out of the household's resolver.
type Headroom interface {
	// Short returns "" when a rebuild is affordable, or a sentence a person
	// can act on when it is not.
	Short() string
}

// ProcHeadroom measures the real router through /proc.
//
// Dir is the proc mount, so a test can point it at a fixture directory.
type ProcHeadroom struct {
	Dir string
	// Process is the comm name AdGuard runs under.
	Process string
}

// RouterHeadroom is the live one.
func RouterHeadroom() ProcHeadroom { return ProcHeadroom{Dir: "/proc", Process: "AdGuardHome"} }

// Short implements Headroom.
//
// It refuses when the memory the router can give a rebuild is less than what
// AdGuard is holding, because that is the size of the second copy a rebuild
// makes. The comparison is deliberately crude and deliberately conservative:
// the failure it prevents is the household losing its resolver, and the cost
// of being wrong in the other direction is only that a restriction lands late.
//
// What the router can give is MemAvailable plus HALF of SwapFree. Swap counts
// because it is what the kernel falls back on instead of killing AdGuard, and
// the warning below tells the household to add it: a guard that then ignored
// it would keep refusing on a router that had done exactly what it was told.
// Only half, because the swap an OpenWrt router has is zram, which stores the
// pages it takes compressed IN RAM. At the roughly 2:1 lzo ratio zram gets on
// a Go heap, a page swapped out still costs about half a page, so half of the
// free swap is about what it really frees. Counting it all would overstate the
// room by exactly the amount that killed AdGuard the first time.
//
// A measurement that cannot be taken is NOT a refusal. If /proc says nothing
// useful, or AdGuard is not running under the expected name, this returns ""
// and the write goes ahead, because a guard that silently disabled the feature
// on any router it did not recognise would be worse than no guard.
func (p ProcHeadroom) Short() string {
	mem, err := p.meminfo()
	if err != nil || mem.available == 0 {
		return ""
	}
	rss, err := p.adguardRSS()
	if err != nil || rss == 0 {
		return ""
	}
	room := mem.available + mem.swapFree/2
	if room >= rss {
		return ""
	}
	const mb = 1 << 20
	var have, fix string
	if mem.swapFree == 0 {
		have = fmt.Sprintf("only %d MB is available and there is no free swap", mem.available/mb)
		fix = "Fix it by giving the router swap (zram-swap) or by removing a large blocklist"
	} else {
		have = fmt.Sprintf("only %d MB is available, counting half of the %d MB of free swap "+
			"since zram keeps what it swaps in RAM", room/mb, mem.swapFree/mb)
		fix = "Fix it by removing a large blocklist, or wait: AdGuard usually shrinks after a restart"
	}
	return fmt.Sprintf(
		"AdGuard is holding %d MB and %s, so rebuilding its filtering engine would "+
			"need memory this router does not have. Curfew did NOT touch AdGuard's filter "+
			"lists, because on 2026-08-08 that rebuild got AdGuard OOM-killed and the whole "+
			"house lost DNS for 88 seconds. %s; until then curfew retries every pass, and "+
			"AdGuard's own update interval picks the change up at the latest",
		rss/mb, have, fix)
}

type meminfo struct {
	// available is MemAvailable, the kernel's own estimate of what can be
	// handed out without swapping, in bytes.
	available uint64
	// swapFree is SwapFree in bytes; 0 when the router has no swap.
	swapFree uint64
}

// meminfo reads the two numbers Short needs. A missing MemAvailable is an
// error (the guard then stands aside); a missing SwapFree is no swap.
func (p ProcHeadroom) meminfo() (meminfo, error) {
	var m meminfo
	data, err := os.ReadFile(filepath.Join(p.Dir, "meminfo"))
	if err != nil {
		return m, err
	}
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		var dst *uint64
		switch {
		case strings.HasPrefix(line, "MemAvailable:"):
			dst, found = &m.available, true
		case strings.HasPrefix(line, "SwapFree:"):
			dst = &m.swapFree
		default:
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return m, fmt.Errorf("cannot read %q", line)
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return m, err
		}
		*dst = kb * 1024
	}
	if !found {
		return m, fmt.Errorf("no MemAvailable in %s/meminfo", p.Dir)
	}
	return m, nil
}

// adguardRSS is what AdGuard currently has resident, in bytes.
func (p ProcHeadroom) adguardRSS() (uint64, error) {
	entries, err := os.ReadDir(p.Dir)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(p.Dir, e.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != p.Process {
			continue
		}
		status, err := os.ReadFile(filepath.Join(p.Dir, e.Name(), "status"))
		if err != nil {
			return 0, err
		}
		for _, line := range strings.Split(string(status), "\n") {
			if !strings.HasPrefix(line, "VmRSS:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("cannot read VmRSS from %q", line)
			}
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb * 1024, nil
		}
	}
	return 0, fmt.Errorf("no process named %s under %s", p.Process, p.Dir)
}
