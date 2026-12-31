class_name GSSecuritySubject
extends GSSimSecuritySubject

## Who a counter counts against. A peer id dies with the socket, so counting per connection is dodged by reconnecting; the scope is what survives (docs/rationale.md).
## UID follows an account across addresses (chat, commands, votes); ADDRESS covers what happens before an identity exists (connection floods, wrong RCON passwords); BOTH counts each event in both scopes, at double the counters.
## The prefixes mirror GameSpice Moderation's, which this addon must not name; the self-test asserts they agree with the real addon, since a comment does not fail.

enum Scope {
	## The account behind the event. Survives a reconnect.
	UID = 0,
	## The address behind the event. Survives a new account.
	ADDRESS = 1,
	## Both, counted separately. Two counters, two chances to trip.
	BOTH = 2,
}

const PREFIX_UID := "uid:"
const PREFIX_ADDRESS := "ip:"

## Addresses no rule may act against, however it is configured.
## Loopback is the operator's own console and every headless test; "unknown" is every client the transport could not ask, in one bucket, so banning it refuses everybody while looking idle.
const NEVER_ACT: Array[String] = ["127.0.0.1", "::1", "localhost", "unknown", ""]


static func scope_name(scope: int) -> String:
	match scope:
		Scope.UID: return "uid"
		Scope.ADDRESS: return "address"
		Scope.BOTH: return "both"
	return "unknown(%d)" % scope


static func parse_scope(text: String) -> int:
	match text.strip_edges().to_lower():
		"uid", "account", "player": return Scope.UID
		"address", "ip": return Scope.ADDRESS
		"both": return Scope.BOTH
	return -1


