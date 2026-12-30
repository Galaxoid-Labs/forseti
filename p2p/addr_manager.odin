package p2p

import "core:fmt"
import "core:math/rand"

import "core:sync"
import "../crypto"
import "../wire"

MAX_KNOWN_ADDRESSES :: 5000
// Limits that keep one party from owning the table (Bitcoin Core gets the
// same effect from bucketing by source group and address group):
//  - one SOURCE network group (the /16 of the peer that told us) may
//    contribute at most 1/16 of the table;
//  - one ADDRESS network group (/16 for IPv4, /32 for IPv6) may hold at most
//    this many entries — an attacker with a few subnets cannot fill it.
MAX_ADDRS_PER_SOURCE_GROUP :: MAX_KNOWN_ADDRESSES / 16
MAX_ADDRS_PER_ADDR_GROUP   :: 64
// Core's addr rate limit per peer: a bucket of at most 1000 tokens refilled at
// 0.1/s; a getaddr we sent grants 1000 (the reply). Excess addresses are dropped.
ADDR_TOKENS_PER_SEC :: 0.1
ADDR_TOKENS_MAX     :: 1000.0

Known_Address :: struct {
	services:  u64,
	net:       wire.Addr_V2_Net,
	addr:      []byte,    // heap-owned (4B IPv4, 16B IPv6, 32B Tor/I2P)
	port:      u16,
	timestamp: u32,
	source_group: u32, // network group of whoever told us; 0 = trusted (DNS seed, config)
}

Addr_Manager :: struct {
	mutex:     sync.Mutex, // RPC threads read (getnodeaddresses) while P2P mutates
	addresses: [dynamic]^Known_Address,
	seen:      map[u64]int,   // keyed hash(net,addr,port) → index in addresses
	by_source: map[u32]int,   // entries per source group
	by_group:  map[u32]int,   // entries per address group
	k0, k1:    u64,           // random per-run key: peers cannot aim addresses at one hash slot
}

addr_manager_init :: proc(am: ^Addr_Manager) {
	am.addresses = make([dynamic]^Known_Address, 0, 256)
	am.seen = make(map[u64]int, 512)
	am.by_source = make(map[u32]int, 64)
	am.by_group = make(map[u32]int, 512)
	am.k0 = rand.uint64()
	am.k1 = rand.uint64()
}

addr_manager_destroy :: proc(am: ^Addr_Manager) {
	for ka in am.addresses {
		delete(ka.addr)
		free(ka)
	}
	delete(am.addresses)
	delete(am.seen)
	delete(am.by_source)
	delete(am.by_group)
}

// Network group of an address: the unit an attacker has to pay for. IPv4 /16,
// IPv6 /32, anything else by network + first byte. Never 0.
addr_group :: proc(net: wire.Addr_V2_Net, addr: []byte) -> u32 {
	g := u32(net) << 24
	#partial switch net {
	case .IPv4:
		if len(addr) >= 2 { g |= u32(addr[0]) << 8 | u32(addr[1]) }
	case .IPv6:
		if len(addr) >= 4 {
			g ~= u32(addr[0]) << 24 | u32(addr[1]) << 16 | u32(addr[2]) << 8 | u32(addr[3])
			g |= 0x8000_0000
		}
	case:
		if len(addr) >= 1 { g |= u32(addr[0]) }
	}
	return g == 0 ? 1 : g
}

// Group of a dotted IPv4 string ("a.b.c.d") — for peers and dial candidates.
// Anything else hashes to a group of its own kind. Never 0.
addr_group_of_string :: proc(address: string) -> u32 {
	octets: [2]u32
	n, cur, digits := 0, u32(0), 0
	for i in 0 ..< len(address) {
		c := address[i]
		if c >= '0' && c <= '9' {
			cur = cur * 10 + u32(c - '0')
			digits += 1
			continue
		}
		if c == '.' && digits > 0 && cur <= 255 && n < 2 {
			octets[n] = cur
			n += 1
			cur, digits = 0, 0
			if n == 2 {
				a := [2]byte{byte(octets[0]), byte(octets[1])}
				return addr_group(.IPv4, a[:])
			}
			continue
		}
		break
	}
	h: u32 = 2166136261
	for i in 0 ..< len(address) {
		h = (h ~ u32(address[i])) * 16777619
	}
	return h | 0xC000_0000
}

// Core's timestamp hygiene: a time that is absurdly old or in the future is
// replaced by "five days ago", and what a peer tells us is aged two hours.
// Eviction is by oldest timestamp, so an unchecked future time made an entry
// permanent — the whole table could be filled with entries that never left.
_addr_sane_time :: proc(ts: u32, now: i64, from_peer: bool) -> u32 {
	if now <= 0 {
		return ts
	}
	t := i64(ts)
	if t <= 100_000_000 || t > now + 600 {
		t = now - 5 * 24 * 3600
	}
	if from_peer {
		t -= 2 * 3600
	}
	return u32(max(t, 1))
}

// Addresses nobody can dial from the public network are never worth keeping
// (and are a cheap way to waste dial attempts).
_addr_routable :: proc(net: wire.Addr_V2_Net, addr: []byte) -> bool {
	#partial switch net {
	case .IPv4:
		if len(addr) != 4 { return false }
		a, b := addr[0], addr[1]
		switch {
		case a == 0, a == 10, a == 127, a >= 224: return false
		case a == 169 && b == 254: return false
		case a == 172 && b >= 16 && b <= 31: return false
		case a == 192 && b == 168: return false
		case a == 100 && b >= 64 && b <= 127: return false
		}
	case .IPv6:
		if len(addr) != 16 { return false }
		all_zero := true
		for i in 0 ..< 15 {
			if addr[i] != 0 { all_zero = false; break }
		}
		if all_zero && addr[15] <= 1 { return false } // :: and ::1
		if addr[0] == 0xfe && addr[1] & 0xc0 == 0x80 { return false } // link-local
		if addr[0] & 0xfe == 0xfc { return false } // unique local
		if addr[0] == 0xff { return false } // multicast
	}
	return true
}

// Add an address. Deduplicates by (net, addr, port); updates the timestamp if
// it exists. `source_group` is the network group of the peer that told us
// (0 = trusted source: DNS seed, config); `now` enables timestamp hygiene.
// Returns true if newly added.
addr_manager_add :: proc(am: ^Addr_Manager, ka: ^Known_Address, source_group: u32 = 0, now: i64 = 0) -> bool {
	sync.mutex_lock(&am.mutex)
	defer sync.mutex_unlock(&am.mutex)
	if ka.port == 0 || !_addr_routable(ka.net, ka.addr) {
		return false
	}
	h := _addr_hash(am, ka.net, ka.addr, ka.port)
	ts := _addr_sane_time(ka.timestamp, now, source_group != 0)

	idx, found := am.seen[h]
	if found {
		// Update timestamp if newer.
		existing := am.addresses[idx]
		if ts > existing.timestamp {
			existing.timestamp = ts
		}
		// Update services if non-zero.
		if ka.services != 0 {
			existing.services = ka.services
		}
		return false
	}

	group := addr_group(ka.net, ka.addr)
	if am.by_group[group] >= MAX_ADDRS_PER_ADDR_GROUP {
		return false
	}
	if source_group != 0 && am.by_source[source_group] >= MAX_ADDRS_PER_SOURCE_GROUP {
		return false
	}

	// At capacity — evict the oldest entry.
	if len(am.addresses) >= MAX_KNOWN_ADDRESSES {
		oldest_idx := 0
		oldest_ts := am.addresses[0].timestamp
		for i in 1 ..< len(am.addresses) {
			if am.addresses[i].timestamp < oldest_ts {
				oldest_ts = am.addresses[i].timestamp
				oldest_idx = i
			}
		}
		_addr_manager_remove(am, oldest_idx)
	}

	// Clone addr bytes to heap.
	new_ka := new(Known_Address)
	new_ka.services = ka.services
	new_ka.net = ka.net
	new_ka.port = ka.port
	new_ka.timestamp = ts
	new_ka.source_group = source_group
	new_ka.addr = make([]byte, len(ka.addr))
	copy(new_ka.addr, ka.addr)

	new_idx := len(am.addresses)
	append(&am.addresses, new_ka)
	am.seen[h] = new_idx
	am.by_group[group] += 1
	if source_group != 0 {
		am.by_source[source_group] += 1
	}
	return true
}

// Return up to `count` random addresses (Fisher-Yates partial shuffle).
addr_manager_get_random :: proc(am: ^Addr_Manager, count: int, allocator := context.allocator) -> []^Known_Address {
	sync.mutex_lock(&am.mutex)
	defer sync.mutex_unlock(&am.mutex)
	n := min(count, len(am.addresses))
	if n <= 0 {
		return nil
	}

	// Build index array.
	indices := make([]int, len(am.addresses), context.temp_allocator)
	for i in 0 ..< len(am.addresses) {
		indices[i] = i
	}

	// Fisher-Yates partial shuffle: pick n random from the array.
	for i in 0 ..< n {
		j := i + int(rand.uint32()) % (len(indices) - i)
		indices[i], indices[j] = indices[j], indices[i]
	}

	result := make([]^Known_Address, n, allocator)
	for i in 0 ..< n {
		result[i] = am.addresses[indices[i]]
	}
	return result
}

// Get next connectable IPv4 address as "ip:port" string + port int.
// Iterates from a random offset to avoid always connecting to the same peers.
// `avoid_groups`: network groups we already have an outbound connection to —
// candidates in them are skipped, so the outbound peers are spread over
// different networks (Core connects to one peer per /16).
addr_manager_get_connectable :: proc(am: ^Addr_Manager, avoid_groups: []u32 = nil) -> (addr_str: string, port: int, ok: bool) {
	sync.mutex_lock(&am.mutex)
	defer sync.mutex_unlock(&am.mutex)
	if len(am.addresses) == 0 {
		return "", 0, false
	}

	start := int(rand.uint32()) % len(am.addresses)
	for i in 0 ..< len(am.addresses) {
		idx := (start + i) % len(am.addresses)
		ka := am.addresses[idx]

		// Only connect to IPv4 for now (we don't have Tor/I2P/CJDNS support).
		if ka.net != .IPv4 || len(ka.addr) != 4 {
			continue
		}
		if len(avoid_groups) > 0 {
			g := addr_group(ka.net, ka.addr)
			taken := false
			for a in avoid_groups {
				if a == g { taken = true; break }
			}
			if taken { continue }
		}

		addr_str = fmt.aprintf("%d.%d.%d.%d", ka.addr[0], ka.addr[1], ka.addr[2], ka.addr[3])
		return addr_str, int(ka.port), true
	}

	return "", 0, false
}

addr_manager_count :: proc(am: ^Addr_Manager) -> int {
	return len(am.addresses)
}

addr_manager_ipv4_count :: proc(am: ^Addr_Manager) -> int {
	count := 0
	for ka in am.addresses {
		if ka.net == .IPv4 {
			count += 1
		}
	}
	return count
}

// Remove entry at index, maintaining seen map consistency.
_addr_manager_remove :: proc(am: ^Addr_Manager, idx: int) {
	ka := am.addresses[idx]
	h := _addr_hash(am, ka.net, ka.addr, ka.port)
	delete_key(&am.seen, h)
	group := addr_group(ka.net, ka.addr)
	if n := am.by_group[group]; n <= 1 { delete_key(&am.by_group, group) } else { am.by_group[group] = n - 1 }
	if ka.source_group != 0 {
		if n := am.by_source[ka.source_group]; n <= 1 { delete_key(&am.by_source, ka.source_group) } else { am.by_source[ka.source_group] = n - 1 }
	}
	delete(ka.addr)
	free(ka)

	last := len(am.addresses) - 1
	if idx != last {
		// Move last element into the vacated slot.
		moved := am.addresses[last]
		am.addresses[idx] = moved
		mh := _addr_hash(am, moved.net, moved.addr, moved.port)
		am.seen[mh] = idx
	}
	resize(&am.addresses, last)
}

// Dedup key: SipHash-2-4 over (net, addr, port) under the per-run key.
_addr_hash :: proc(am: ^Addr_Manager, net: wire.Addr_V2_Net, addr: []byte, port: u16) -> u64 {
	buf: [3 + 64]byte
	buf[0] = byte(net)
	buf[1] = byte(port)
	buf[2] = byte(port >> 8)
	n := copy(buf[3:], addr)
	return crypto.siphash_2_4(am.k0, am.k1, buf[:3 + n])
}
