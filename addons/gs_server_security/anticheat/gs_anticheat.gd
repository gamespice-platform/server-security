@tool
class_name GSAntiCheat
extends Node

## Server-side detectors, reporting into the same rule engine as everything else: a detection is a [GSSecurityEvent], so windows, ladders, exemptions and dry run apply unchanged.
## There is no client-side component; wallhacks are stopped by interest management in the netcode, not detection (docs/anticheat.md).

const CHANNEL := "anticheat"
const SERVICE := &"gs_anticheat"

## The longest client-supplied string a logged detection carries. See [method _loggable].
const LOGGED_STRING_MAX := 96

## A detector fired. [param impossible] separates proof from suspicion.
signal detected(
	session: GSClientSession, kind: StringName, impossible: bool, detail: Dictionary
)

@export_group("Wiring")

@export var guard_ref: GSNodeRef = null

@export_group("Configuration")

@export var config: GSAntiCheatConfig = null

@export var config_file: String = "user://cfg/anticheat.json"

@export_group("Reference simulation")

## A callable that re-simulates one tick: the check a threshold cannot match, since the server can reject any claim that differs from where the command should have led.
## Signature: [code]func(session, from_position, from_velocity, command, delta) -> Vector3[/code], the position the server believes in.
@export var movement_reference: Callable = Callable()

var guard: GSSecurityManager = null

## Every player's track, the largest values seen and the detectors themselves, which are Rust: they run per tick, command and shot.
var _watch := GSSimAntiCheatWatch.new()

var _detections: Dictionary = {}


func _ready() -> void:
	if Engine.is_editor_hint():
		return

	if config == null:
		config = GSAntiCheatConfig.new()

	if config_file != "":
		config.apply_json_file(config_file)

	config.apply_env()
	config.apply_cli()

	var valid := config.validate()
	if not valid.ok:
		GSLog.error(
			CHANNEL, "the anti-cheat config is wrong", {"detail": valid.error.message}
		)
		return

	if guard_ref == null:
		guard_ref = GSNodeRef.of_service(GSSecurityManager.SERVICE)

	if guard_ref.mode == GSNodeRef.Mode.REGISTRY \
			and GSRegistry.get_service(guard_ref.service) == null:
		var waited := await GSRegistry.await_service(guard_ref.service, 10.0)
		if not waited.ok:
			GSLog.warn(CHANNEL, "no security manager: detections go nowhere")
			return

	guard = guard_ref.resolve_or_null(self, CHANNEL) as GSSecurityManager
	GSRegistry.register(SERVICE, self)

	if guard != null:
		_audit_rules()

	GSLog.info(
		CHANNEL,
		"detectors up",
		{
			"dry_run": config.dry_run,
			"reference": movement_reference.is_valid(),
			"envelope": config.max_horizontal_speed > 0.0,
		}
	)

	if not movement_reference.is_valid() and config.max_horizontal_speed <= 0.0:
		# Both halves off is a legitimate first-week configuration and an easy
		# thing to leave that way by accident, so it is named rather than silent.
		GSLog.info(
			CHANNEL,
			"movement is not being checked: set a reference simulator, or "
			+ "measure max_horizontal_speed from sec_ac_status"
		)


func _exit_tree() -> void:
	GSRegistry.unregister_instance(SERVICE, self)


## Refuses a rule that would act on one behavioural signal, which eventually bans a good player unnoticed.
## Named at boot, when it can still be changed.
func _audit_rules() -> void:
	if not config.refuse_single_shot_behavioural or guard.policy == null:
		return

	for rule in guard.policy.enabled_rules():
		if not GSAntiCheatEvent.is_suspicious(rule.event):
			continue
		if rule.threshold > 1:
			continue
		if rule.step_for(1).action == GSSecurityAction.Kind.NONE \
				or rule.step_for(1).action == GSSecurityAction.Kind.WARN:
			continue

		rule.enabled = false
		GSLog.error(
			CHANNEL,
			"rule '%s' would punish a single behavioural detection and has been "
				% rule.id + "disabled",
			{
				"event": String(rule.event),
				"why": "aim analysis describes a very good player as readily as "
					+ "a cheat; raise the threshold or make the first step a warn",
			}
		)



## One simulated tick of a player's movement.
## [param command] is the controller's input, passed straight back to [member movement_reference] and otherwise unread.
# native-twin: GSSimAntiCheatWatch.observe_move
func observe_move(
	session: GSClientSession,
	position: Vector3,
	velocity: Vector3,
	on_ground: bool,
	delta: float,
	command: Variant = null
) -> void:
	_watch.observe_move(
		self, session, position, velocity, on_ground, delta, command
	)


## One command from a client, for the timing check.
## [param client_delta] is the simulated time the client claims; more than has elapsed is the shape of both a speed hack and a timer cheat.
# native-twin: GSSimAntiCheatWatch.observe_command
func observe_command(
	session: GSClientSession, client_delta: float, sequence: int = -1
) -> void:
	_watch.observe_command(self, session, client_delta, sequence)


## One shot. [param cycle_time_sec] is what the weapon says it allows.
# native-twin: GSSimAntiCheatWatch.observe_shot
func observe_shot(
	session: GSClientSession,
	weapon_id: StringName = &"",
	cycle_time_sec: float = 0.0
) -> void:
	_watch.observe_shot(self, session, weapon_id, cycle_time_sec)


## One hit, for the reach check. Distances in metres.
# native-twin: GSSimAntiCheatWatch.observe_hit
func observe_hit(
	session: GSClientSession,
	distance_m: float,
	weapon_range_m: float,
	headshot: bool = false
) -> void:
	_watch.observe_hit(self, session, distance_m, weapon_range_m, headshot)


## A view-angle change, for the aim detectors. Degrees.
## [param to_target_degrees] is the angle to the nearest enemy; pass a large number when none, since a fast turn onto nothing is just looking around.
# native-twin: GSSimAntiCheatWatch.observe_aim
func observe_aim(
	session: GSClientSession,
	delta_degrees: float,
	to_target_degrees: float,
	_delta: float
) -> void:
	_watch.observe_aim(self, session, delta_degrees, to_target_degrees)


## Called when a shot is fired, to judge how long the crosshair had been on target.
# native-twin: GSSimAntiCheatWatch.observe_trigger
func observe_trigger(session: GSClientSession) -> void:
	_watch.observe_trigger(self, session)


## What the client says it is running.
func observe_build(session: GSClientSession, build_hash: String) -> void:
	if not _running() or not config.watch_integrity or session == null:
		return
	if config.accepted_build_hashes.is_empty():
		return

	if not config.accepted_build_hashes.has(build_hash):
		_report(session, GSAntiCheatEvent.INTEGRITY, 1.0, {
			"reported": build_hash
		})


## A detection's detail, made safe to write to a log.
## Client-supplied strings (build string, weapon id) are escaped and cut here: format_fields quotes but does not escape a newline, so one could forge a log record or write a megabyte.
## Numbers the server measured pass through unchanged.
static func _loggable(detail: Dictionary) -> Dictionary:
	var out := {}
	for key: Variant in detail:
		var value: Variant = detail[key]
		if value is String or value is StringName:
			var text := String(value)
			var cut := text.length() > LOGGED_STRING_MAX
			text = text.left(LOGGED_STRING_MAX).c_escape()
			out[key] = text + ("..." if cut else "")
		else:
			out[key] = value
	return out


# native-twin: GSSimAntiCheatWatch.running
func _running() -> bool:
	return _watch.running(self)


func _report(
	session: GSClientSession,
	kind: StringName,
	magnitude: float,
	detail: Dictionary
) -> void:
	_detections[kind] = int(_detections.get(kind, 0)) + 1

	var impossible := GSAntiCheatEvent.is_impossible(kind)
	detected.emit(session, kind, impossible, detail)

	if config.dry_run:
		# Logged and counted, never reported into the rule engine, so no rule can act on it.
		# Separate from the guard's dry run: operators trust chat rules long before an unmeasured movement threshold.
		GSLog.info(CHANNEL, "would report %s" % kind, _loggable(detail))
		return

	guard.report_session(kind, session, magnitude, detail)


## Drops a player's tracking state. Call on disconnect, or peers leak.
# native-twin: GSSimAntiCheatWatch.forget
func forget(session: GSClientSession) -> void:
	_watch.forget(session)


func describe() -> Dictionary:
	return {
		"enabled": _running(),
		"dry_run": config.dry_run if config != null else true,
		"reference": movement_reference.is_valid(),
		"tracking": _watch.tracking(),
		"detections": _detections.duplicate(),
		"peak_speed": _watch.peak_speed,
		"peak_tick_distance": _watch.peak_tick_distance,
		"peak_time_ratio": _watch.peak_time_ratio,
	}


func describe_lines() -> PackedStringArray:
	var out := PackedStringArray()

	if config == null:
		out.append("not configured")
		return out

	out.append("state       %s%s" % [
		"on" if config.enabled else "OFF",
		"  [dry run: reporting nothing to the rules]" if config.dry_run else "",
	])
	out.append("movement    %s" % (
		"re-simulated (unbypassable)" if movement_reference.is_valid()
		else ("envelope only" if config.max_horizontal_speed > 0.0
			else "NOT CHECKED")
	))
	out.append("tracking    %d players" % _watch.tracking())

	# The peaks are the point of this listing: they are how an operator sets a
	# threshold from what their game actually does rather than from a guess.
	out.append("")
	out.append("peaks seen (set your limits above these)")
	out.append("  horizontal speed   %.2f  (limit %s)" % [
		_watch.peak_speed,
		"off" if config.max_horizontal_speed <= 0.0
			else "%.2f" % config.max_horizontal_speed
	])
	out.append("  rise               %.2f  (limit %s)" % [
		_watch.peak_vertical,
		"off" if config.max_vertical_speed <= 0.0
			else "%.2f" % config.max_vertical_speed
	])
	out.append("  distance per tick  %.2f  (limit %s)" % [
		_watch.peak_tick_distance,
		"off" if config.max_tick_distance <= 0.0
			else "%.2f" % config.max_tick_distance
	])
	out.append("  time ratio         %.3f  (limit %.3f)" % [
		_watch.peak_time_ratio, config.max_time_ratio
	])

	if _detections.is_empty():
		out.append("")
		out.append("nothing detected yet")
		return out

	out.append("")
	out.append("detections")
	for kind in _detections:
		out.append("  %-32s %d%s" % [
			String(kind), int(_detections[kind]),
			"" if GSAntiCheatEvent.is_impossible(kind) else "   (behavioural)"
		])

	return out
