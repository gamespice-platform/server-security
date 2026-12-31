class_name GSSecurityWindow
extends GSSimSecurityWindow

## Sliding-window counters, one per subject, with a hard bound on memory.
## Sliding, not bucketed: a bucket resetting on a boundary is walked through by five messages either side of it.
## The bounds are a security control: unbounded per-event and per-address structures are a memory-exhaustion target reachable by exactly the traffic watched, so entries and subjects are capped, oldest first. A subject at the cap is far past any threshold, so its rule has long fired.

## Most timestamps held for one subject.
## Comfortably above any sane threshold: a rule needing more has already tripped hundreds of events ago.
const MAX_ENTRIES_PER_SUBJECT := 256

## Most subjects tracked at once, per window.
## Reached only under attack or on a very large server; the oldest-seen subject is evicted.
const MAX_SUBJECTS := 4096

## Subjects idle longer than this are swept, in seconds.
const IDLE_EVICTION_SEC := 900.0

## How often the sweep runs, in milliseconds. Sweeping per event costs more than
## the memory it saves.
const SWEEP_INTERVAL_MS := 30_000

## How long the window is, in seconds.
var window_sec: float = 10.0

## subject -> Array of [timestamp_ms, weight]
var _entries: Dictionary = {}

## subject -> last touched, in ticks
var _last_seen: Dictionary = {}

var _last_sweep_ms: int = 0
var _evicted: int = 0
var _dropped: int = 0


func _init(p_window_sec: float = 10.0) -> void:
	window_sec = maxf(0.1, p_window_sec)


func clear() -> void:
	_entries.clear()
	_last_seen.clear()


func subject_count() -> int:
	return _entries.size()


func describe() -> Dictionary:
	return {
		"window_sec": window_sec,
		"subjects": _entries.size(),
		"evicted": _evicted,
		"overflowed": _dropped,
	}
