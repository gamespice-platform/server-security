@tool
class_name GSSecurityManager
extends GSSimSecurityManager

## The guard: counts what the watchers report, decides, and acts. Place one beside a [GSServer] and it attaches itself; registered as [code]gs_security[/code].
## A game reports its own events through [method report] too, which is why the event vocabulary is open.
## It ships in dry run: see [member GSSecurityConfig.dry_run].

const CHANNEL := "security"
const SERVICE := &"gs_security"

## A rule tripped. [param applied] is false in dry run or when withheld.
signal tripped(entry: GSSecurityLedger.Entry)

## A rule acted on somebody. Never emitted in dry run.
signal acted(subject: String, action: int, duration_sec: int, rule_id: StringName)

@export_group("Wiring")

## The server to guard. Defaults to whichever one is in [GSRegistry].
@export var server_ref: GSNodeRef = null

## How long to wait for that server, when it is found through the registry.
@export_range(0.0, 60.0, 0.5) var attach_timeout_sec: float = 10.0

@export_group("Configuration")

@export var config: GSSecurityConfig = null

## JSON layered over [member config]. Empty skips the file layer.
@export var config_file: String = "user://cfg/security.json"

## The rule set. Left null, the shipped defaults are used.
@export var policy: GSSecurityPolicy = null

var server: GSServer = null

## Whatever registered as `gs_moderation`, or null. Duck-typed; never named.
## Read through [method moderation_store]: this cached value may be stale on purpose, as a value latched at [method attach] is wrong on almost every server here.
var moderation: Object = null

var ledger: GSSecurityLedger = null

## event -> Array[GSSecurityRule], rebuilt whenever the policy changes.
var _by_event: Dictionary = {}

## rule_id -> GSSecurityWindow
var _windows: Dictionary = {}

## "rule_id|subject" -> [offence_count, last_trip_unix]
var _offences: Dictionary = {}

var _attached: bool = false
var _events_seen: int = 0
var _last_offence_sweep: int = 0


func _ready() -> void:
	if Engine.is_editor_hint():
		return

	if server_ref == null:
		server_ref = GSNodeRef.of_service(GSServer.SERVICE)

	# A guard placed beside a server is ready before that server has booted and registered itself,
	# so giving up here leaves a server unguarded with nothing in the log to say why.
	if server_ref.mode == GSNodeRef.Mode.REGISTRY \
			and GSRegistry.get_service(server_ref.service) == null:
		var waited := await GSRegistry.await_service(
			server_ref.service, attach_timeout_sec
		)
		if not waited.ok:
			GSLog.warn(
				CHANNEL,
				"no server to guard: nothing is being watched",
				{"service": String(server_ref.service)}
			)
			return

	var attached := attach()
	if not attached.ok:
		GSLog.warn(
			CHANNEL, "could not attach", {"detail": attached.error.message}
		)


func _exit_tree() -> void:
	GSRegistry.unregister_instance(SERVICE, self)



func attach() -> GSResult:
	if _attached:
		return GSResult.success(self)

	var resolved := server_ref.resolve(self)
	if not resolved.ok:
		return resolved.wrap("A security manager needs a server.")

	server = resolved.value as GSServer
	if server == null:
		return GSResult.fail(
			GSError.CODE_INVALID, "server_ref did not resolve to a GSServer."
		)

	var configured := _load_config_and_policy()
	if not configured.ok:
		return configured

	_reindex()

	if config.dump_rules_file != "":
		policy.save_json_file(config.dump_rules_file)

	ledger = GSSecurityLedger.new(config.ledger_size)

	moderation = GSRegistry.get_service(&"gs_moderation")

	GSRegistry.register(SERVICE, self)
	_register_console()
	_attached = true

	_log_guarding()

	return GSResult.success(self)


## Layers the config file, environment and command line, then the rules file over the shipped defaults.
func _load_config_and_policy() -> GSResult:
	if config == null:
		config = GSSecurityConfig.new()

	if config_file != "":
		var loaded := config.apply_json_file(config_file)
		if not loaded.ok:
			GSLog.warn(
				CHANNEL,
				"the security config file could not be read; using defaults",
				{"detail": loaded.error.message}
			)

	config.apply_env()
	config.apply_cli()

	var valid := config.validate()
	if not valid.ok:
		return valid

	if policy == null:
		policy = GSSecurityPolicy.defaults()

	var rules_loaded := policy.apply_json_file(config.rules_file)
	if not rules_loaded.ok:
		# Refused rather than partially applied. A rule file with a mistake in it
		# would otherwise leave some rules from the file and some from the
		# defaults, which is a rule set nobody wrote and nobody can reason about.
		GSLog.error(
			CHANNEL,
			"the rules file was refused; the shipped defaults are in force",
			{"detail": rules_loaded.error.message, "file": config.rules_file}
		)
		policy = GSSecurityPolicy.defaults()

	return GSResult.success(self)


func _log_guarding() -> void:
	GSLog.info(
		CHANNEL,
		"guarding",
		{
			"rules": policy.enabled_rules().size(),
			"dry_run": is_dry_run(),
			"moderation": moderation_store() != null,
		}
	)

	if moderation == null:
		# Named once, at boot, because the difference is invisible afterwards: a gag still happens but does not survive a reconnect.
		# "not yet", rather than "none": a game's module publishes the store after the server boots, so this is the ordinary case.
		# `sec_status` asks again and says what is in force.
		GSLog.info(
			CHANNEL,
			"no moderation store yet: until one registers, punishments last only as "
			+ "long as the connection. sec_status says what is in force now"
		)


## Rebuilds the event index. Call after changing the policy at runtime.
func _reindex() -> void:
	_by_event.clear()

	for rule in policy.enabled_rules():
		var list: Array = _by_event.get(rule.event, [])
		list.append(rule)
		_by_event[rule.event] = list

		if not _windows.has(rule.id):
			_windows[rule.id] = GSSecurityWindow.new(rule.window_sec)
		else:
			(_windows[rule.id] as GSSecurityWindow).window_sec = rule.window_sec

		if config != null and config.warn_unknown_events \
				and not GSSecurityEvent.is_known(rule.event) \
				and not GSAntiCheatEvent.ALL.has(rule.event):
			# Almost always a typo. The symptom otherwise is a rule that never
			# fires, which looks exactly like one that is working and not needed.
			GSLog.warn(
				CHANNEL,
				"rule '%s' watches '%s', which no shipped watcher reports"
					% [rule.id, rule.event],
				{"hint": "a game reporting it itself is fine; a typo is not"}
			)



var _entry_type: Variant = GSSecurityLedger.Entry


func _log(rule: GSSecurityRule, entry: GSSecurityLedger.Entry) -> void:
	var fields := {
		"rule": String(rule.id),
		"subject": entry.subject,
		"count": entry.count,
		"offence": entry.offence,
		"action": GSSecurityAction.kind_name(entry.action),
		"applied": entry.applied,
	}

	if entry.withheld != "":
		fields["withheld"] = entry.withheld

	if rule.loud:
		GSLog.info(CHANNEL, "rule tripped", fields)
	else:
		GSLog.debug(CHANNEL, "rule tripped", fields)



## How many offences a subject has on record for a rule.
func offences_for(rule_id: StringName, subject: String) -> int:
	var state: Array = _offences.get("%s|%s" % [rule_id, subject], [0, 0])
	return int(state[0])


## The current count in a rule's window, without recording anything.
func count_for(rule_id: StringName, subject: String) -> float:
	var window: GSSecurityWindow = _windows.get(rule_id)
	return window.peek(subject) if window != null else 0.0


## Forgets everything about a subject: counters and offence history.
## For after lifting a punishment by hand; otherwise the next event escalates from where the ladder left off and the person just forgiven is gagged again.
func forget(subject: String) -> int:
	var cleared := 0

	for rule_id in _windows:
		(_windows[rule_id] as GSSecurityWindow).clear_subject(subject)

	for key in _offences.keys():
		if String(key).ends_with("|" + subject):
			_offences.erase(key)
			cleared += 1

	return cleared


func forget_all() -> void:
	for rule_id in _windows:
		(_windows[rule_id] as GSSecurityWindow).clear()
	_offences.clear()


## Turns one rule on or off at runtime.
func set_rule_enabled(id: StringName, on: bool) -> GSResult:
	var rule := policy.find(id)
	if rule == null:
		return GSResult.fail(
			GSError.CODE_INVALID, "No rule called '%s'." % id
		)

	rule.enabled = on
	_reindex()
	return GSResult.success(rule)


## Rereads the rules file, so tuning does not need a restart.
func reload_rules() -> GSResult:
	var fresh := GSSecurityPolicy.defaults()
	var loaded := fresh.apply_json_file(config.rules_file)

	if not loaded.ok:
		return loaded.wrap("the rules in force are unchanged")

	policy = fresh
	_reindex()

	return GSResult.success(policy.enabled_rules().size())


## Registers the cvars and commands, waiting for the console if it is not up.
## A guard beside a server is ready before the console exists, and registering unconditionally silently left a working guard with no `sec_status`, `sec_why` or `sv_security` (docs/rationale.md).
func _register_console() -> void:
	if server == null:
		return

	if server.console != null:
		GSSecurityCommands.register(self, server.console)
		return

	# Registered the moment the console exists: state_changed fires through BOOTING after the console's own cvars exist,
	# and before server.cfg runs, so an operator can set sv_security in it.
	if not server.state_changed.is_connected(_on_server_state):
		server.state_changed.connect(_on_server_state)


func _on_server_state(_state: int) -> void:
	if server == null or server.console == null:
		return

	server.state_changed.disconnect(_on_server_state)
	GSSecurityCommands.register(self, server.console)



func describe() -> Dictionary:
	return {
		"enabled": is_enabled(),
		"dry_run": is_dry_run(),
		"rules": policy.rules.size() if policy != null else 0,
		"active_rules": policy.enabled_rules().size() if policy != null else 0,
		"events_seen": _events_seen,
		"moderation": moderation_store() != null,
		"tripped": ledger.total() if ledger != null else 0,
		"applied": ledger.applied_count() if ledger != null else 0,
	}


func describe_lines() -> PackedStringArray:
	var out := PackedStringArray()

	if not _attached:
		out.append("not attached to a server")
		return out

	out.append("state       %s%s" % [
		"on" if is_enabled() else "OFF",
		"  [dry run: counting, not acting]" if is_dry_run() else "",
	])
	out.append("rules       %d active of %d" % [
		policy.enabled_rules().size(), policy.rules.size()
	])
	out.append("store       %s" % (
		"gs-moderation (durable)" if moderation_store() != null
			else "session only (lost on reconnect)"
	))
	out.append("seen        %d events" % _events_seen)
	out.append("tripped     %d (%d applied)" % [
		ledger.total(), ledger.applied_count()
	])

	var tracked := 0
	for rule_id in _windows:
		tracked += (_windows[rule_id] as GSSecurityWindow).subject_count()
	out.append("tracking    %d subjects, %d offence records" % [
		tracked, _offences.size()
	])

	return out
