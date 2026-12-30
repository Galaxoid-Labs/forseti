// Node-facing API: group Core-style --zmqpub<topic>=tcp://... options into
// one Publisher per distinct endpoint and expose typed notify helpers with
// Bitcoin Core's exact payload formats.
package zmq


TOPIC_HASHBLOCK :: "hashblock"
TOPIC_HASHTX    :: "hashtx"
TOPIC_RAWBLOCK  :: "rawblock"
TOPIC_RAWTX     :: "rawtx"
TOPIC_SEQUENCE  :: "sequence"

Node :: struct {
	pubs:        [dynamic]^Publisher,
	by_topic:    map[string]^Publisher,
}

// topics/endpoints: parallel slices (topic name, endpoint string).
setup :: proc(topics: []string, endpoints: []string) -> ^Node {
	if len(topics) == 0 {
		return nil
	}
	z := new(Node)
	z.pubs = make([dynamic]^Publisher, 0, len(topics))
	z.by_topic = make(map[string]^Publisher)

	// One publisher per distinct endpoint, carrying all its topics.
	for t, i in topics {
		ep := endpoints[i]
		shared: ^Publisher
		for p, j in z.pubs {
			if endpoints_equal(p, ep) {
				shared = z.pubs[j]
				break
			}
		}
		if shared != nil {
			shared.topics[t] = true
		} else {
			np := publisher_start(ep, []string{t})
			if np != nil {
				append(&z.pubs, np)
			} else {
				continue
			}
			shared = np
		}
		z.by_topic[t] = shared
	}
	if len(z.pubs) == 0 {
		delete(z.pubs)
		delete(z.by_topic)
		free(z)
		return nil
	}
	return z
}

endpoints_equal :: proc(p: ^Publisher, endpoint_str: string) -> bool {
	ep, ok := parse_endpoint(endpoint_str)
	return ok && ep == p.endpoint
}

shutdown :: proc(z: ^Node) {
	if z == nil {
		return
	}
	for p in z.pubs {
		publisher_stop(p)
	}
	delete(z.pubs)
	delete(z.by_topic)
	free(z)
}

// Hashes go out byte-reversed — the order RPCs print and accept — exactly as
// Bitcoin Core publishes them (zmqpublishnotifier.cpp: data[31 - i] = hash[i]).
// A subscriber feeds the bytes straight into getblock / getrawtransaction.
_display_order :: proc(hash: [32]byte) -> (out: [32]byte) {
	for i in 0 ..< 32 {
		out[31 - i] = hash[i]
	}
	return
}

// Block connected at the tip. hash = internal byte order.
notify_block :: proc(z: ^Node, hash: [32]byte, raw_block: []byte) {
	if z == nil {
		return
	}
	h := _display_order(hash)
	notify(z.by_topic[TOPIC_HASHBLOCK], TOPIC_HASHBLOCK, h[:])
	if len(raw_block) > 0 {
		notify(z.by_topic[TOPIC_RAWBLOCK], TOPIC_RAWBLOCK, raw_block)
	}
}

// `sequence`: a block joined the active chain. Fired for EVERY connected
// block (sync, reorg branches, generated and submitted blocks), like Core's
// BlockConnected; hashblock/rawblock above are tip announcements only.
notify_block_connect :: proc(z: ^Node, hash: [32]byte) {
	if z == nil {
		return
	}
	h := _display_order(hash)
	seq_payload: [33]byte
	copy(seq_payload[:32], h[:])
	seq_payload[32] = 'C'
	notify(z.by_topic[TOPIC_SEQUENCE], TOPIC_SEQUENCE, seq_payload[:])
}

notify_block_disconnect :: proc(z: ^Node, hash: [32]byte) {
	if z == nil {
		return
	}
	h := _display_order(hash)
	seq_payload: [33]byte
	copy(seq_payload[:32], h[:])
	seq_payload[32] = 'D'
	notify(z.by_topic[TOPIC_SEQUENCE], TOPIC_SEQUENCE, seq_payload[:])
}

// Transaction accepted to the mempool.
// A transaction entered the mempool: hashtx, rawtx and `sequence` 'A'.
// `mempool_seq` is the mempool's own sequence number for this event.
notify_tx :: proc(z: ^Node, txid: [32]byte, raw_tx: []byte, mempool_seq: u64) {
	if z == nil {
		return
	}
	t := _display_order(txid)
	notify(z.by_topic[TOPIC_HASHTX], TOPIC_HASHTX, t[:])
	if len(raw_tx) > 0 {
		notify(z.by_topic[TOPIC_RAWTX], TOPIC_RAWTX, raw_tx)
	}
	payload := _tx_sequence_payload(txid, 'A', mempool_seq)
	notify(z.by_topic[TOPIC_SEQUENCE], TOPIC_SEQUENCE, payload[:])
}

// A transaction left the mempool without being confirmed (replaced, evicted,
// expired, conflicted): `sequence` 'R'.
notify_tx_removed :: proc(z: ^Node, txid: [32]byte, mempool_seq: u64) {
	if z == nil {
		return
	}
	payload := _tx_sequence_payload(txid, 'R', mempool_seq)
	notify(z.by_topic[TOPIC_SEQUENCE], TOPIC_SEQUENCE, payload[:])
}

// `sequence` body for a mempool event: hash (display order), label,
// 8-byte little-endian mempool sequence.
_tx_sequence_payload :: proc(txid: [32]byte, label: byte, mempool_seq: u64) -> (payload: [41]byte) {
	t := _display_order(txid)
	copy(payload[:32], t[:])
	payload[32] = label
	for i in 0 ..< 8 {
		payload[33 + i] = byte(mempool_seq >> (uint(i) * 8))
	}
	return
}
