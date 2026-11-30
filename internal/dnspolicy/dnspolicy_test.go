package dnspolicy

import (
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/wighawag/curfew/internal/adguard"
	"github.com/wighawag/curfew/internal/lanhosts"
	"github.com/wighawag/curfew/internal/schedule"
)

// The worked example from the brief: eli has internet from 08:00 to 22:00
// (nftables, by MAC, already working) and additionally no streaming between
// 08:00 and 10:00 (AdGuard, by IP, the thing being built).
func eliProfiles() *schedule.Profiles {
	return &schedule.Profiles{
		Profiles: []schedule.Profile{{
			Name:    "eli",
			Devices: []string{"14:e0:1d:6a:9c:6c", "04:92:26:1e:6b:55"},
			Restrictions: []schedule.Restriction{{
				Name:     "no streaming",
				Services: []string{"youtube", "netflix"},
				Lists:    []string{"no_streaming"},
				Windows: []schedule.Window{{
					Days:  schedule.AllDays,
					Start: "08:00", End: "10:00",
				}},
			}},
		}},
		BlockLists: map[string][]string{
			"no_streaming": {"twitch.tv", "iplayer.bbc.co.uk"},
		},
	}
}

func at(hhmm string) time.Time {
	t, err := time.Parse("2006-01-02 15:04", "2026-08-10 "+hhmm)
	if err != nil {
		panic(err)
	}
	return t
}

var eliAddrs = map[string]lanhosts.Addresses{
	"14:e0:1d:6a:9c:6c": {IPv6: []string{"fd96:17c2:5378:0:df0c:d02b:894a:72f"}},
	"04:92:26:1e:6b:55": {IPv6: []string{"fd96:17c2:5378:0:75fc:3167:87c6:8b1e"}},
}

var eliPinned = map[string]string{
	"14:e0:1d:6a:9c:6c": "192.168.1.123",
}

func TestInsideTheWindowTheRestrictionIsDesired(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))

	c, ok := d.Clients["curfew-eli"]
	if !ok {
		t.Fatalf("no client for eli, got %+v", d.Clients)
	}
	if !contains(c.BlockedServices, "youtube") || !contains(c.BlockedServices, "netflix") {
		t.Errorf("catalogue services not blocked: %v", c.BlockedServices)
	}
	if c.UseGlobalBlockedServices {
		t.Error("use_global_blocked_services must be false or the per-client list is ignored")
	}
	if !strings.Contains(d.FilterList, "||twitch.tv^$client=curfew-eli") {
		t.Errorf("the custom domain rule is missing:\n%s", d.FilterList)
	}
	// BOTH families must be present, or the restriction silently misses every
	// query the device sends over the other one. Measured on the live router:
	// more than half of recent DNS queries arrive over IPv6.
	if !contains(c.IDs, "192.168.1.123") {
		t.Errorf("the pinned IPv4 lease is missing from the ids: %v", c.IDs)
	}
	if !contains(c.IDs, "fd96:17c2:5378:0:df0c:d02b:894a:72f") {
		t.Errorf("the observed IPv6 address is missing from the ids: %v", c.IDs)
	}
}

// The other half of the window, and the one a test suite usually forgets. A
// restriction that never lifts is as wrong as one that never applies.
func TestOutsideTheWindowNothingIsRestricted(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("11:00"))

	c, ok := d.Clients["curfew-eli"]
	if !ok {
		t.Fatal("the client should still exist, holding the addresses")
	}
	if len(c.BlockedServices) != 0 {
		t.Errorf("services still blocked outside the window: %v", c.BlockedServices)
	}
	if !c.UseGlobalBlockedServices {
		t.Error("with nothing blocked, the client should defer to the global setting")
	}
	if strings.Contains(d.FilterList, "twitch.tv") {
		t.Errorf("the domain rule survived past the window:\n%s", d.FilterList)
	}
}

// The safety property, as amended by ADR 0012: an IPv4 address is attributed
// to a device only when the DHCP server attests that THIS MAC holds it (the
// lease file), or when it is the device's pin and no OTHER MAC holds it. DHCP
// reissues addresses, and an address credited to the wrong MAC would restrict
// the WRONG CHILD.
func TestAnIPv4HeldByAnotherDeviceIsNeverAttributedToThePinnedOwner(t *testing.T) {
	observed := map[string]lanhosts.Addresses{
		"14:e0:1d:6a:9c:6c": {IPv6: []string{"fd96::1"}},
		// Somebody else, in no profile, holds eli's pinned address right now
		// (a lease that predates the pin, or a fixed address just moved).
		"aa:bb:cc:dd:ee:ff": {IPv4: "192.168.1.123"},
	}
	d := Compute(eliProfiles(), eliPinned, observed, at("09:00"))
	c := d.Clients["curfew-eli"]
	if contains(c.IDs, "192.168.1.123") {
		t.Errorf("an address another MAC holds was attributed to eli: %v", c.IDs)
	}
	// The control: the IPv6 address from the same observation IS used.
	if !contains(c.IDs, "fd96::1") {
		t.Errorf("the observed IPv6 address should still be used: %v", c.IDs)
	}
}

// The move window (ADR 0012). A device given a new fixed address keeps its old
// lease until it renews, which is up to half the lease time. Both addresses
// are its own for that window, so both carry its restriction: otherwise
// changing an address would be a way to escape one.
func TestDuringAMoveBothTheOldLeaseAndTheNewPinCarryTheRestriction(t *testing.T) {
	observed := map[string]lanhosts.Addresses{
		"14:e0:1d:6a:9c:6c": {IPv4: "192.168.1.226"}, // still on the old lease
	}
	pinned := map[string]string{"14:e0:1d:6a:9c:6c": "192.168.1.150"}
	c := Compute(eliProfiles(), pinned, observed, at("09:00")).Clients["curfew-eli"]
	if !contains(c.IDs, "192.168.1.226") || !contains(c.IDs, "192.168.1.150") {
		t.Errorf("want both the leased and the pinned address during the move, got %v", c.IDs)
	}
}

// After the renewal the old address is no longer this MAC's, so it leaves the
// client on the very next pass and cannot follow a stranger who is given it.
func TestAfterTheMoveTheOldAddressIsDropped(t *testing.T) {
	observed := map[string]lanhosts.Addresses{
		"14:e0:1d:6a:9c:6c": {IPv4: "192.168.1.150"},
		"aa:bb:cc:dd:ee:ff": {IPv4: "192.168.1.226"}, // a stranger got the old one
	}
	pinned := map[string]string{"14:e0:1d:6a:9c:6c": "192.168.1.150"}
	c := Compute(eliProfiles(), pinned, observed, at("09:00")).Clients["curfew-eli"]
	if contains(c.IDs, "192.168.1.226") {
		t.Errorf("the old address followed the device after it moved: %v", c.IDs)
	}
	n := 0
	for _, id := range c.IDs {
		if id == "192.168.1.150" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want the new address exactly once, got %v", c.IDs)
	}
}

// A profile whose devices have no address at all cannot be restricted. It must
// say so rather than create an object that matches nothing.
func TestAProfileWithNoKnownAddressIsReportedNotFaked(t *testing.T) {
	d := Compute(eliProfiles(), map[string]string{}, map[string]lanhosts.Addresses{}, at("09:00"))
	if len(d.Clients) != 0 {
		t.Errorf("a client was created with no addresses: %+v", d.Clients)
	}
	if len(d.Unresolved) != 1 || d.Unresolved[0] != "eli" {
		t.Errorf("the profile must be reported as unresolved, got %v", d.Unresolved)
	}
	if strings.Contains(d.FilterList, "twitch.tv") {
		t.Errorf("a rule was emitted for a client that does not exist:\n%s", d.FilterList)
	}
}

// The partial case is the one most likely to look fine and behave badly: the
// restriction applies on the phone and not on the laptop.
func TestAProfileWithSomeDevicesUnaddressedIsReported(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned,
		map[string]lanhosts.Addresses{"14:e0:1d:6a:9c:6c": {IPv6: []string{"fd96::1"}}}, at("09:00"))
	if len(d.PartiallyResolved) != 1 || d.PartiallyResolved[0] != "eli" {
		t.Errorf("want eli reported as partially resolved, got %v", d.PartiallyResolved)
	}
	// And it must still restrict what it CAN, since fail-open on the
	// refinement means covering the devices that are known.
	if len(d.Clients) != 1 {
		t.Errorf("the addressable device should still be covered: %+v", d.Clients)
	}
}

// A household not using restrictions must get no curfew objects at all.
func TestAProfileWithNoRestrictionsGetsNoAdGuardObject(t *testing.T) {
	ps := &schedule.Profiles{Profiles: []schedule.Profile{
		{Name: "ronan", Devices: []string{"14:e0:1d:6a:9c:6c"}},
	}}
	d := Compute(ps, eliPinned, eliAddrs, at("09:00"))
	if len(d.Clients) != 0 {
		t.Errorf("curfew created an AdGuard client for a profile with no restrictions: %+v", d.Clients)
	}
}

// The list text must be stable across passes, or every tick looks like a
// window boundary and re-fetches the list several times a minute.
func TestTheRenderedListIsStableAcrossPasses(t *testing.T) {
	a := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	b := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:30"))
	if a.FilterList != b.FilterList {
		t.Errorf("the list changed between two passes inside the same window:\n%q\n%q",
			a.FilterList, b.FilterList)
	}
}

// An IPv6 address rotating must NOT change the served list, because the rules
// reference the client by name. If it did, a phone would trigger a list
// refetch several times a day.
func TestARotatedIPv6AddressDoesNotChangeTheServedList(t *testing.T) {
	before := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	rotated := map[string]lanhosts.Addresses{
		"14:e0:1d:6a:9c:6c": {IPv6: []string{"fd96:17c2:5378:0:aaaa:bbbb:cccc:dddd"}},
		"04:92:26:1e:6b:55": {IPv6: []string{"fd96:17c2:5378:0:75fc:3167:87c6:8b1e"}},
	}
	after := Compute(eliProfiles(), eliPinned, rotated, at("09:00"))
	if before.FilterList != after.FilterList {
		t.Error("a rotated privacy address changed the filter list, which would " +
			"re-fetch it several times a day per device")
	}
	// But the client object MUST change, or the new address is unrestricted.
	if before.Clients["curfew-eli"].SameAs(after.Clients["curfew-eli"]) {
		t.Error("the client object did not pick up the rotated address")
	}
}

// ---- reconcile ----

func TestReconcileWritesNothingWhenAdGuardAlreadyAgrees(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{
		clients: []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters: []adguard.FilterList{{URL: "http://192.168.1.1:8080/x.txt", Enabled: true}},
	}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/x.txt", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Changed() {
		t.Errorf("a converged AdGuard was written to anyway: %+v", report)
	}
	if api.wrote {
		t.Errorf("writes were issued: %v", api.calls)
	}
}

// THE control for this package: a household's own AdGuard client must survive
// a reconcile untouched. This is the same class of assertion as the foreign
// uci entry, and the same class of bug that the previous stage's gate missed.
func TestAHouseholdsOwnAdGuardClientIsNeverTouched(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	theirs := adguard.ClientObject{Name: "Dad's laptop", IDs: []string{"192.168.1.221"},
		BlockedServices: []string{"facebook"}}
	api := &fakeAPI{clients: []adguard.ClientObject{theirs}}

	if _, err := Reconcile(api, d, "http://192.168.1.1:8080/x.txt", true, nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range api.calls {
		if strings.Contains(c, "Dad's laptop") {
			t.Errorf("curfew acted on the household's own client: %q", c)
		}
	}
	if api.deleted["Dad's laptop"] {
		t.Error("curfew DELETED the household's own AdGuard client")
	}
	// The control: it did do its own work, so this is not passing because
	// nothing happened at all.
	if len(api.added) == 0 {
		t.Errorf("curfew's own client was never created: %v", api.calls)
	}
}

// The API guard itself, at the level below: even asked directly, a write to an
// unowned client must be refused.
func TestTheClientAPIRefusesToTouchAnUnownedName(t *testing.T) {
	c := adguard.NewClient("127.0.0.1:3000", "parent", "x")
	if err := c.DeleteClient("Dad's laptop"); err == nil {
		t.Error("deleting an unowned client must be refused before any request is made")
	}
	if err := c.UpdateClient(adguard.ClientObject{Name: "Dad's laptop"}); err == nil {
		t.Error("updating an unowned client must be refused")
	}
}

func TestAStaleCurfewClientIsRemoved(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{clients: []adguard.ClientObject{
		d.Clients["curfew-eli"],
		{Name: "curfew-deleted-profile", IDs: []string{"192.168.1.9"}},
	}}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/x.txt", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !api.deleted["curfew-deleted-profile"] {
		t.Errorf("a curfew client for a profile that no longer exists was left behind: %v", api.calls)
	}
	if len(report.ClientsRemoved) != 1 {
		t.Errorf("the removal should be reported: %+v", report)
	}
}

func TestTheListIsRegisteredWhenAdGuardDoesNotHaveIt(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.ListRegistered {
		t.Errorf("the filter list was never subscribed: %v", api.calls)
	}
	// add_url fetches as part of validating, so a refresh on top would be a
	// redundant second fetch.
	if report.Refreshed {
		t.Error("a freshly added list should not also be refreshed")
	}
}

func TestAWindowBoundaryRefreshesTheList(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{
		clients: []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters: []adguard.FilterList{{URL: "http://192.168.1.1:8080/curfew.txt", Enabled: true}},
	}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Refreshed {
		t.Error("a changed list must be refreshed, or AdGuard picks it up in up to 24 hours")
	}
	// And it must be refreshed BY URL. Refreshing everything is what took the
	// household's DNS down: see adguard.RefreshFilterURL.
	if !contains(api.calls, "refresh http://192.168.1.1:8080/curfew.txt") {
		t.Errorf("curfew's own list was not the thing refreshed: %v", api.calls)
	}
}

// Re-fetching one list means disabling and re-enabling it, so a daemon that
// dies between the two halves leaves curfew's list switched off in AdGuard.
// Nothing else would ever switch it back on, and every exception in it would
// be silently gone.
func TestACurfewListLeftDisabledIsSwitchedBackOn(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{
		clients: []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters: []adguard.FilterList{{URL: "http://192.168.1.1:8080/curfew.txt", Enabled: false}},
	}
	// Nothing changed this pass: the list text is exactly what is being served.
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Refreshed {
		t.Errorf("a disabled curfew list was left disabled: %v", api.calls)
	}
	if !report.Changed() {
		t.Error("switching the list back on is a change and must be reported as one")
	}
}

// The guard that stops curfew doing to the household what it did on
// 2026-08-08: a filter-list write forces AdGuard to rebuild its whole
// filtering engine, and on a router that cannot afford the second copy the
// kernel kills it and everyone loses DNS.
func TestNoFilterListIsWrittenWhenTheRouterCannotAffordTheRebuild(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))

	// Registration, which is the more expensive of the two.
	api := &fakeAPI{}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, shortMemory{})
	if err != nil {
		t.Fatal(err)
	}
	if report.ListRegistered {
		t.Errorf("a list was registered on a router with no memory to rebuild: %v", api.calls)
	}
	if report.Deferred == "" {
		t.Error("skipping the write SILENTLY is the worst of both: it must be reported")
	}

	// And the refresh.
	api = &fakeAPI{
		clients: []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters: []adguard.FilterList{{URL: "http://192.168.1.1:8080/curfew.txt", Enabled: true}},
	}
	report, err = Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", true, shortMemory{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Refreshed {
		t.Errorf("a refresh was issued on a router with no memory to rebuild: %v", api.calls)
	}

	// THE CONTROL: with memory to spare the same pass does write, so this is
	// not passing because filter writes are broken.
	api = &fakeAPI{}
	report, err = Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, roomyMemory{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.ListRegistered || report.Deferred != "" {
		t.Errorf("a router with memory to spare was blocked anyway: %+v %v", report, api.calls)
	}
}

// The clients half must NOT be blocked by the memory guard: an AdGuard client
// object is a small write that causes no engine rebuild, and it is what keeps
// a rule pointing at the right child after a device changes address.
func TestTheMemoryGuardStillLetsClientObjectsThrough(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{}
	if _, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", true, shortMemory{}); err != nil {
		t.Fatal(err)
	}
	if len(api.added) == 0 {
		t.Errorf("the memory guard also stopped curfew keeping its clients correct: %v", api.calls)
	}
}

type shortMemory struct{}

func (shortMemory) Short() string { return "no memory to rebuild the filtering engine" }

type roomyMemory struct{}

func (roomyMemory) Short() string { return "" }

// A failure to reach AdGuard must surface, not be swallowed into a report that
// says everything is fine.
func TestAnAPIFailureIsReportedRatherThanSwallowed(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{failList: true}
	if _, err := Reconcile(api, d, "http://x/y.txt", false, nil); err == nil {
		t.Fatal("an unreachable AdGuard must be an error")
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// fakeAPI records what it was asked. It is deliberately dumb: it stores and
// replays, and encodes none of the decision logic under test, so it cannot
// agree with a broken implementation.
type fakeAPI struct {
	clients  []adguard.ClientObject
	filters  []adguard.FilterList
	calls    []string
	added    []string
	deleted  map[string]bool
	wrote    bool
	failList bool
}

func (f *fakeAPI) Clients() ([]adguard.ClientObject, error) {
	if f.failList {
		return nil, errors.New("connection refused")
	}
	f.calls = append(f.calls, "list")
	return f.clients, nil
}

func (f *fakeAPI) AddClient(c adguard.ClientObject) error {
	f.calls = append(f.calls, "add "+c.Name)
	f.added = append(f.added, c.Name)
	f.wrote = true
	return nil
}

func (f *fakeAPI) UpdateClient(c adguard.ClientObject) error {
	f.calls = append(f.calls, "update "+c.Name)
	f.wrote = true
	return nil
}

func (f *fakeAPI) DeleteClient(name string) error {
	f.calls = append(f.calls, "delete "+name)
	if f.deleted == nil {
		f.deleted = map[string]bool{}
	}
	f.deleted[name] = true
	f.wrote = true
	return nil
}

func (f *fakeAPI) Filters() ([]adguard.FilterList, error) {
	f.calls = append(f.calls, "filters")
	return f.filters, nil
}

func (f *fakeAPI) AddFilterURL(name, url string) error {
	f.calls = append(f.calls, "add_url "+url)
	f.wrote = true
	return nil
}

func (f *fakeAPI) RefreshFilterURL(name, url string) error {
	f.calls = append(f.calls, "refresh "+url)
	return nil
}

// A restriction a child can route around with two taps in browser settings is
// not a restriction. Blocking the DoH endpoint hostnames is the cheap half of
// closing that, and it must be on by default.
func TestDoHBootstrapIsBlockedForRestrictedProfilesByDefault(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	// Firefox's canary specifically: NXDOMAIN here disables its automatic DoH.
	if !strings.Contains(d.FilterList, "||use-application-dns.net^$client=curfew-eli") {
		t.Errorf("the Firefox canary is not blocked:\n%s", d.FilterList)
	}
	if !strings.Contains(d.FilterList, "||cloudflare-dns.com^$client=curfew-eli") {
		t.Errorf("a well-known DoH endpoint is not blocked:\n%s", d.FilterList)
	}
}

// It must apply OUTSIDE the window too. A child sets a DoH endpoint once and
// it persists, so letting them resolve it at 07:00 defeats a restriction that
// begins at 08:00.
func TestDoHBootstrapIsBlockedOutsideTheWindowToo(t *testing.T) {
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("11:00"))
	if !strings.Contains(d.FilterList, "use-application-dns.net") {
		t.Errorf("DoH is resolvable outside the window, which defeats the next one:\n%s", d.FilterList)
	}
	// The control: the actual restriction IS lifted, so this is not just
	// "everything is always blocked".
	if strings.Contains(d.FilterList, "twitch.tv") {
		t.Errorf("the streaming rule survived past its window:\n%s", d.FilterList)
	}
}

// A household that turns it off must have that respected, and a profile with
// no restrictions must never be touched by it.
func TestDoHBootstrapCanBeTurnedOffAndNeverTouchesUnrestrictedProfiles(t *testing.T) {
	off := false
	ps := eliProfiles()
	ps.BlockDoHBootstrap = &off
	d := Compute(ps, eliPinned, eliAddrs, at("09:00"))
	if strings.Contains(d.FilterList, "use-application-dns.net") {
		t.Errorf("block_doh_bootstrap=false was ignored:\n%s", d.FilterList)
	}
	// The control: the real restriction still applies, so turning DoH blocking
	// off has not turned everything off.
	if !strings.Contains(d.FilterList, "twitch.tv") {
		t.Errorf("turning off DoH blocking also removed the restriction:\n%s", d.FilterList)
	}

	// A parent's profile, with no restrictions at all, gets nothing.
	plain := &schedule.Profiles{Profiles: []schedule.Profile{
		{Name: "ronan", Devices: []string{"14:e0:1d:6a:9c:6c"}},
	}}
	d = Compute(plain, eliPinned, eliAddrs, at("09:00"))
	if strings.Contains(d.FilterList, "use-application-dns.net") {
		t.Errorf("an unrestricted profile had DoH blocked:\n%s", d.FilterList)
	}
}

func (f *fakeAPI) Services() ([]string, error) {
	f.calls = append(f.calls, "services")
	return []string{"youtube", "netflix", "tiktok"}, nil
}

// Registration is gated on having something to say, because registering a list
// forces AdGuard to rebuild its whole filtering engine, which OOM-killed it on
// the real router.
func TestNoFilterListIsRegisteredWhenThereIsNothingToPublish(t *testing.T) {
	ps := &schedule.Profiles{Profiles: []schedule.Profile{
		{Name: "ronan", Devices: []string{"14:e0:1d:6a:9c:6c"}},
	}}
	d := Compute(ps, eliPinned, eliAddrs, at("09:00"))
	if d.HasRules {
		t.Fatalf("baseline: this household has nothing to publish, got %q", d.FilterList)
	}
	api := &fakeAPI{}
	report, err := Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.ListRegistered {
		t.Error("a list with no rules was registered anyway")
	}
	for _, c := range api.calls {
		if strings.HasPrefix(c, "add_url") {
			t.Errorf("add_url was called with nothing to publish: %v", api.calls)
		}
	}

	// The control: a household that HAS a restriction does get one.
	d = Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	if !d.HasRules {
		t.Fatal("a restricted household must have rules to publish")
	}
	api = &fakeAPI{}
	report, _ = Reconcile(api, d, "http://192.168.1.1:8080/curfew.txt", false, nil)
	if !report.ListRegistered {
		t.Errorf("a household with restrictions never got its list: %v", api.calls)
	}
}

// switchableMemory is short until room is set, like a router whose memory
// pressure passes.
type switchableMemory struct{ room bool }

func (s *switchableMemory) Short() string {
	if s.room {
		return ""
	}
	return "no memory to rebuild the filtering engine"
}

func refreshes(calls []string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, "refresh ") {
			n++
		}
	}
	return n
}

// The live failure of 2026-11-25: an always-allowed site was saved, the
// refresh was deferred for memory, and no later pass ever asked again, so the
// site stayed blocked until AdGuard's own 24 h update. A deferred change must
// stay pending and be applied as soon as the router can afford it.
func TestADeferredFilterListRefreshIsRetriedOnceMemoryAllows(t *testing.T) {
	const url = "http://192.168.1.1:8080/curfew.txt"
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{
		clients: []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters: []adguard.FilterList{{URL: url, Enabled: true}},
	}
	mem := &switchableMemory{}
	var logs strings.Builder
	m := NewManager(Config{API: api, Headroom: mem, ListURL: url,
		Log: slog.New(slog.NewTextHandler(&logs, nil))})

	for pass := 1; pass <= 2; pass++ {
		report, err := m.reconcileAdGuard(d)
		if err != nil {
			t.Fatal(err)
		}
		if report.Deferred == "" || report.Refreshed {
			t.Fatalf("pass %d: the guard should have deferred the refresh: %+v", pass, report)
		}
		if report.Changed() {
			t.Errorf("pass %d: a deferral wrote nothing and must not report a change", pass)
		}
		if m.FilterList() != d.FilterList {
			t.Errorf("pass %d: the new list must be served even while AdGuard has not loaded it", pass)
		}
	}
	if n := strings.Count(logs.String(), "was NOT applied"); n != 1 {
		t.Errorf("the deferral should be warned about once, not every pass; got %d:\n%s", n, logs.String())
	}

	mem.room = true
	report, err := m.reconcileAdGuard(d)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Refreshed || refreshes(api.calls) != 1 {
		t.Fatalf("the deferred change was not retried once memory allowed: %+v %v", report, api.calls)
	}

	// The control: once applied, it is not refreshed again for nothing.
	if report, _ = m.reconcileAdGuard(d); report.Refreshed || refreshes(api.calls) != 1 {
		t.Errorf("an applied list was refreshed again: %+v %v", report, api.calls)
	}
}

// Same bookkeeping for a pass that fails before it reaches the refresh: the
// change is not lost to an AdGuard that was briefly unreachable.
func TestAFilterListChangeCutShortByAnAdGuardErrorIsRetried(t *testing.T) {
	const url = "http://192.168.1.1:8080/curfew.txt"
	d := Compute(eliProfiles(), eliPinned, eliAddrs, at("09:00"))
	api := &fakeAPI{
		clients:  []adguard.ClientObject{d.Clients["curfew-eli"]},
		filters:  []adguard.FilterList{{URL: url, Enabled: true}},
		failList: true,
	}
	m := NewManager(Config{API: api, ListURL: url})
	if _, err := m.reconcileAdGuard(d); err == nil {
		t.Fatal("baseline: an unreachable AdGuard must be an error")
	}
	api.failList = false
	report, err := m.reconcileAdGuard(d)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Refreshed {
		t.Errorf("the change was lost to one failed pass: %+v %v", report, api.calls)
	}
}
