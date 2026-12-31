class_name GSSecurityAction
extends GSSimSecurityAction

## What a rule does when it trips, and the two backends that can do it.
## Each action has a durable form (a GameSpice Moderation record, surviving reconnect) and a fallback (session flags, gone with the connection); both are supported so this addon does not depend on another optional one. GameSpice Moderation is reached duck-typed via `gs_moderation`, never named, since a missing class_name fails to parse.

enum Kind {
	## Count and remember, do nothing. What a rule is set to while it is being
	## tuned, and the only honest setting for one an operator is not yet sure of.
	NONE = 0,
	## On record against the subject, enforcing nothing.
	WARN = 1,
	## May not use text chat.
	GAG = 2,
	## May not use voice.
	VOICE_MUTE = 3,
	## Both at once, which is what "mute" means to most operators.
	SILENCE = 4,
	## Removed from the server once.
	KICK = 5,
	## Cannot connect at all.
	BAN = 6,
}

## GameSpice Moderation's own Kind values, which this addon must not name.
## The other half of the coupling described on [GSSecuritySubject], asserted against the real addon in the self-test.
const MOD_KIND_BAN := 0
const MOD_KIND_KICK := 1
const MOD_KIND_VOICE_MUTE := 2
const MOD_KIND_GAG := 3
const MOD_KIND_WARN := 4


static func parse_kind(text: String) -> int:
	match text.strip_edges().to_lower():
		"none", "count", "off": return Kind.NONE
		"warn": return Kind.WARN
		"gag", "chat_mute": return Kind.GAG
		"voice_mute", "voice": return Kind.VOICE_MUTE
		"silence", "mute": return Kind.SILENCE
		"kick": return Kind.KICK
		"ban": return Kind.BAN
	return -1
