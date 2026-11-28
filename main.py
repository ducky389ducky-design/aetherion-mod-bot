import asyncio
import collections
import difflib
import json
import os
import re
import sqlite3
import sys
import time
import traceback
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Literal, Optional, Union

import discord
from discord import app_commands
from dotenv import load_dotenv

# Ensure print() logs flush immediately in Bothost Docker console
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(line_buffering=True)
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(line_buffering=True)

load_dotenv()

# =====================================================================
# DEFAULT AUTO-MOD CONFIGURATION
# =====================================================================

DEFAULT_MOD_CONFIG = {
    "anti_spam_enabled": True,
    "anti_invite_enabled": True,
    "anti_scam_enabled": True,
    "max_warnings": 3,                   # 3 warnings -> auto mute
    "spam_mute_minutes": 60,             # 1 hour mute on 3/3 warnings
    "escalate_repeat_mutes": True,       # 1h -> 6h -> 24h if muted multiple times in 24h
    "warning_decay_hours": 24,           # Active warnings expire after 24h of good behavior
    "invite_action": "mute_1week",       # 'mute_1week' (7 days) or 'kick'
    "scam_mute_days": 7,                 # 7 days mute for scam links / multi-channel raid
    "mod_log_channel_id": None,          # Set with /setmodlog
}

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_db_path() -> str:
    candidates = []
    if os.getenv("DATA_DIR"):
        candidates.append(os.getenv("DATA_DIR", ""))
    if os.path.isdir("/app"):
        candidates.append("/app/data")
    candidates.append(BASE_DIR)

    for folder in candidates:
        if not folder:
            continue
        try:
            os.makedirs(folder, exist_ok=True)
            test_file = os.path.join(folder, ".write_test")
            with open(test_file, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(test_file)
            return os.path.join(folder, "mod_bot.db")
        except Exception as exc:
            print(f"[WARN] Data folder {folder} not writable ({exc}), trying fallback...")
    return os.path.join(BASE_DIR, "mod_bot.db")


DB_PATH = _resolve_db_path()


# =====================================================================
# SQLITE PERSISTENCE LAYER
# =====================================================================


class ModDatabase:
    """Fast persistent SQLite storage for warnings, mutes, whitelist, and settings."""

    def __init__(self, db_path: str = DB_PATH) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=TRUNCATE;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_db()
        self._seed_defaults()

    def _init_db(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                guild_id INTEGER NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (guild_id, key)
            );

            CREATE TABLE IF NOT EXISTS warnings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                reason TEXT NOT NULL,
                moderator_id INTEGER,
                created_at REAL NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_warnings_guild_user
                ON warnings(guild_id, user_id, active, created_at);

            CREATE TABLE IF NOT EXISTS mod_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                action_type TEXT NOT NULL,
                duration_minutes INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                sample_text TEXT,
                created_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_actions_guild_user
                ON mod_actions(guild_id, user_id, created_at);

            CREATE TABLE IF NOT EXISTS whitelist (
                guild_id INTEGER NOT NULL,
                target_type TEXT NOT NULL CHECK(target_type IN ('channel', 'role')),
                target_id INTEGER NOT NULL,
                PRIMARY KEY (guild_id, target_type, target_id)
            );
            """
        )

    def _seed_defaults(self) -> None:
        # Global defaults stored under guild_id = 0 as fallback
        self._conn.execute("BEGIN")
        try:
            for k, v in DEFAULT_MOD_CONFIG.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings (guild_id, key, value) VALUES (0, ?, ?)",
                    (k, json.dumps(v)),
                )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_setting(self, guild_id: int, key: str, default: Any = None) -> Any:
        row = self._conn.execute(
            "SELECT value FROM settings WHERE guild_id = ? AND key = ?",
            (guild_id, key),
        ).fetchone()
        if row is None:
            row = self._conn.execute(
                "SELECT value FROM settings WHERE guild_id = 0 AND key = ?",
                (key,),
            ).fetchone()
        if row is None:
            return DEFAULT_MOD_CONFIG.get(key, default)
        try:
            return json.loads(row["value"])
        except Exception:
            return row["value"]

    def set_setting(self, guild_id: int, key: str, value: Any) -> None:
        self._conn.execute(
            "INSERT INTO settings (guild_id, key, value) VALUES (?, ?, ?) "
            "ON CONFLICT(guild_id, key) DO UPDATE SET value = excluded.value",
            (guild_id, key, json.dumps(value)),
        )

    def get_guild_settings(self, guild_id: int) -> dict[str, Any]:
        merged = dict(DEFAULT_MOD_CONFIG)
        for gid in (0, guild_id):
            rows = self._conn.execute(
                "SELECT key, value FROM settings WHERE guild_id = ?", (gid,)
            ).fetchall()
            for r in rows:
                try:
                    merged[r["key"]] = json.loads(r["value"])
                except Exception:
                    merged[r["key"]] = r["value"]
        return merged

    # ----------------- Whitelist -----------------

    def add_whitelist(self, guild_id: int, target_type: Literal["channel", "role"], target_id: int) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO whitelist (guild_id, target_type, target_id) VALUES (?, ?, ?)",
            (guild_id, target_type, target_id),
        )

    def remove_whitelist(self, guild_id: int, target_type: Literal["channel", "role"], target_id: int) -> bool:
        cur = self._conn.execute(
            "DELETE FROM whitelist WHERE guild_id = ? AND target_type = ? AND target_id = ?",
            (guild_id, target_type, target_id),
        )
        return cur.rowcount > 0

    def get_whitelist(self, guild_id: int) -> dict[str, set[int]]:
        rows = self._conn.execute(
            "SELECT target_type, target_id FROM whitelist WHERE guild_id = ?",
            (guild_id,),
        ).fetchall()
        out: dict[str, set[int]] = {"channel": set(), "role": set()}
        for r in rows:
            out[r["target_type"]].add(int(r["target_id"]))
        return out

    # ----------------- Warnings & Punishments -----------------

    def add_warning(
        self,
        guild_id: int,
        user_id: int,
        username: str,
        reason: str,
        moderator_id: Optional[int] = None,
    ) -> int:
        """Adds a warning and returns the user's current active warning count."""
        now = time.time()
        decay_hours = float(self.get_setting(guild_id, "warning_decay_hours", 24))
        cutoff = now - (decay_hours * 3600.0) if decay_hours > 0 else 0.0

        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if cutoff > 0:
                self._conn.execute(
                    "UPDATE warnings SET active = 0 WHERE guild_id = ? AND user_id = ? AND active = 1 AND created_at < ?",
                    (guild_id, user_id, cutoff),
                )
            self._conn.execute(
                """
                INSERT INTO warnings (guild_id, user_id, username, reason, moderator_id, created_at, active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (guild_id, user_id, username, reason, moderator_id, now),
            )
            cnt = self._conn.execute(
                "SELECT COUNT(*) AS c FROM warnings WHERE guild_id = ? AND user_id = ? AND active = 1",
                (guild_id, user_id),
            ).fetchone()["c"]
            self._conn.execute("COMMIT")
            return int(cnt)
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_active_warnings(self, guild_id: int, user_id: int) -> list[dict[str, Any]]:
        now = time.time()
        decay_hours = float(self.get_setting(guild_id, "warning_decay_hours", 24))
        cutoff = now - (decay_hours * 3600.0) if decay_hours > 0 else 0.0
        if cutoff > 0:
            self._conn.execute(
                "UPDATE warnings SET active = 0 WHERE guild_id = ? AND user_id = ? AND active = 1 AND created_at < ?",
                (guild_id, user_id, cutoff),
            )
        rows = self._conn.execute(
            """
            SELECT id, reason, moderator_id, created_at
            FROM warnings
            WHERE guild_id = ? AND user_id = ? AND active = 1
            ORDER BY created_at DESC
            """,
            (guild_id, user_id),
        ).fetchall()
        return [dict(r) for r in rows]

    def clear_active_warnings(self, guild_id: int, user_id: int) -> int:
        cur = self._conn.execute(
            "UPDATE warnings SET active = 0 WHERE guild_id = ? AND user_id = ? AND active = 1",
            (guild_id, user_id),
        )
        return cur.rowcount

    def record_action(
        self,
        guild_id: int,
        user_id: int,
        username: str,
        action_type: str,
        duration_minutes: int,
        reason: str,
        sample_text: str = "",
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO mod_actions (guild_id, user_id, username, action_type, duration_minutes, reason, sample_text, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (guild_id, user_id, username, action_type, duration_minutes, reason, sample_text[:500], time.time()),
        )

    def count_recent_spam_mutes(self, guild_id: int, user_id: int, hours: float = 24.0) -> int:
        cutoff = time.time() - (hours * 3600.0)
        row = self._conn.execute(
            """
            SELECT COUNT(*) AS c
            FROM mod_actions
            WHERE guild_id = ? AND user_id = ? AND action_type = 'spam_mute' AND created_at >= ?
            """,
            (guild_id, user_id, cutoff),
        ).fetchone()
        return int(row["c"]) if row else 0

    def get_user_actions(self, guild_id: int, user_id: int, limit: int = 10) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT action_type, duration_minutes, reason, created_at
            FROM mod_actions
            WHERE guild_id = ? AND user_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (guild_id, user_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_recent_guild_actions(self, guild_id: int, limit: int = 8) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT user_id, username, action_type, duration_minutes, reason, created_at
            FROM mod_actions
            WHERE guild_id = ?
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (guild_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


db = ModDatabase()


# =====================================================================
# SMART INVITE, SCAM, AND TOKEN-FARM SPAM DETECTORS
# =====================================================================

# 1) Discord invite patterns (official + sneaky spaced + redirect services)
EXPLICIT_INVITE_RE = re.compile(
    r"(?:https?://)?(?:www\.|ptb\.|canary\.)?"
    r"(?:discord\s*\.\s*gg|discord(?:app)?\s*\.\s*com\s*/\s*invite)"
    r"\s*/\s*([a-zA-Z0-9-]{2,32})",
    re.IGNORECASE,
)
THIRD_PARTY_INVITE_RE = re.compile(
    r"(?:https?://)?(?:www\.)?(?:dsc\.gg|discord\.me|discord\.io)/([a-zA-Z0-9_-]{2,32})",
    re.IGNORECASE,
)
SHORT_GG_RE = re.compile(r"(?:^|\s)\.gg/([a-zA-Z0-9-]{3,32})\b", re.IGNORECASE)

# 2) Known Nitro/Steam phishing & compromised-account bait
SCAM_PHISHING_RE = re.compile(
    r"(?:"
    r"dlscord|discrod|dicsord|discord-nitro|nitro-drop|steamcommunlty|steampowerd|stearncommunity"
    r"|(?:free\s+nitro|claim\s+your\s+nitro|airdrop\s+nitro).{0,60}https?://"
    r"|@everyone.{0,80}(?:free\s+nitro|crypto\s+giveaway|steam\s+gift)"
    r")",
    re.IGNORECASE | re.DOTALL,
)

# 3) Cleanups before gibberish analysis so emojis/mentions/URLs never false-positive
CLEAN_DISCORD_TOKENS_RE = re.compile(
    r"<a?:[a-zA-Z0-9_]+:\d+>|<@!?\d+>|<#\d+>|<@&\d+>|https?://\S+"
)
CHAR_FLOOD_RE = re.compile(r"(.)\1{6,}", re.IGNORECASE)        # 7+ identical chars in a row: 'aaaaaaa'
CHUNK_REPEAT_RE = re.compile(r"(.{2,3})\1{3,}", re.IGNORECASE)  # 4+ repeats of 2-3 chars: 'asdasdasd'
CONSONANT_MASH_RE = re.compile(r"[bcdfghjklmnpqrstvwxz]{7,}", re.IGNORECASE)

QWERTY_ROWS = (
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
)


def extract_invite_candidates(content: str) -> tuple[list[str], bool, list[str]]:
    """
    Returns (explicit_discord_codes, has_third_party_invite, tentative_short_gg_codes).
    """
    explicit_codes = [m.group(1) for m in EXPLICIT_INVITE_RE.finditer(content)]
    has_third_party = bool(THIRD_PARTY_INVITE_RE.search(content))
    short_codes = [m.group(1) for m in SHORT_GG_RE.finditer(content)]
    return explicit_codes, has_third_party, short_codes


def _has_qwerty_mash(word: str) -> bool:
    low = word.lower()
    if len(low) < 6 or low in ("qwerty",):
        return False
    for row in QWERTY_ROWS:
        for i in range(len(row) - 4):
            sub = row[i : i + 5]
            if sub in low:
                return True
    return False


def normalize_for_repeat(text: str) -> str:
    cleaned = text.lower().strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return cleaned


def check_single_message_spam(content: str, mention_count: int) -> Optional[str]:
    """
    Inspects a single message for flood, spaced-letter spam ('a a a a a a'), or keyboard mash.
    Returns human-readable reason if spam, otherwise None.
    """
    if mention_count >= 5:
        return "Mass mention spam (5+ mentions in one message)"

    if content.count("\n") >= 14:
        return "Wall-of-newlines flood"

    stripped_clean = CLEAN_DISCORD_TOKENS_RE.sub(" ", content).strip()
    if not stripped_clean:
        return None

    # 1) Character flood ('aaaaaaaa', 'wwwwwwwww')
    if CHAR_FLOOD_RE.search(stripped_clean):
        return "Character flood spam (repeating the same character)"

    # 2) Spaced single-letter spam ('a a a a a a', 'e r t y u i')
    words = stripped_clean.split()
    if len(words) >= 4:
        one_char_words = sum(1 for w in words if len(w) == 1)
        if one_char_words >= 4 and (one_char_words / len(words)) >= 0.75:
            return "Spaced single-letter spam (e.g. 'a a a a')"
        if len(set(w.lower() for w in words)) == 1:
            return "Repeated word flood in single message"

    # 3) Repeating 2-3 letter chunks ('asdasdasd', 'qweqweqwe', 'jkjkjkjk')
    no_spaces = re.sub(r"\s+", "", stripped_clean)
    if len(no_spaces) >= 8 and CHUNK_REPEAT_RE.search(no_spaces):
        return "Repeated letter-pattern mash"

    # 4) Ultra-low character variety on longer text ('ababababab', 'hahahahahahaha')
    alpha_only = re.sub(r"[^a-zA-Zа-яА-ЯёЁ0-9]", "", stripped_clean).lower()
    if len(alpha_only) >= 10 and len(set(alpha_only)) <= 2:
        return "Repetitive 1–2 character spam"

    # 5) Keyboard mash / random consonant smash ('asdfghjkl', 'dfghjklzxc')
    for raw_w in words:
        w = re.sub(r"[^a-zA-Z]", "", raw_w)
        if len(w) < 6:
            continue
        if _has_qwerty_mash(w):
            return "Keyboard mash / random letters"
        if CONSONANT_MASH_RE.search(w):
            return "Random consonant smash / gibberish"
        if len(w) >= 11:
            vowels = sum(1 for ch in w.lower() if ch in "aeiouy")
            if (vowels / len(w)) < 0.12:
                return "Random letter gibberish"

    return None


class UserActivityTracker:
    """In-memory tracker for slowmode copy-paste farming, short-message farming, bursts, and raids."""

    def __init__(self) -> None:
        # (guild_id, user_id) -> deque of (timestamp, channel_id, norm_text, message_id)
        self._history: dict[tuple[int, int], Deque[tuple[float, int, str, int]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=12)
        )
        # Prevent double-warning on sub-second burst race conditions
        self._last_punished_at: dict[tuple[int, int], float] = {}

    def record_and_analyze(
        self,
        guild_id: int,
        user_id: int,
        channel_id: int,
        message_id: int,
        content: str,
    ) -> tuple[Optional[Literal["raid", "spam"]], Optional[str]]:
        now = time.time()
        key = (guild_id, user_id)
        norm = normalize_for_repeat(content)

        buf = self._history[key]
        buf.append((now, channel_id, norm, message_id))

        # 1) Multi-channel scam/raid detection: same non-empty message across 3+ channels in 14s
        if len(norm) >= 6:
            same_recent_channels = {
                cid for (ts, cid, txt, _) in buf if (now - ts) <= 14.0 and txt == norm
            }
            if len(same_recent_channels) >= 3:
                return "raid", "Cross-channel spam raid (same message posted in 3+ channels)"

        # Cooldown of 2.0s between consecutive spam strikes so rapid lag bursts don't stack 3 strikes instantly
        if (now - self._last_punished_at.get(key, 0.0)) < 2.0:
            return None, None

        # 2) Fast message flood (in channels without slowmode): 6+ messages in 6 seconds
        last_6s = [item for item in buf if (now - item[0]) <= 6.0]
        if len(last_6s) >= 6:
            self._last_punished_at[key] = now
            return "spam", "Fast message flood (6+ messages in 6 seconds)"

        # Look at messages in the same channel over the last 90 seconds (catches 5s–15s slowmode farmers!)
        recent_90s = [txt for (ts, cid, txt, _) in buf if cid == channel_id and (now - ts) <= 90.0 and txt]

        # 3) Exact or near-identical copy-paste farming (3x in a row, or 4 of last 5)
        if len(recent_90s) >= 3 and norm:
            last3 = recent_90s[-3:]
            if last3[0] == last3[1] == last3[2]:
                self._last_punished_at[key] = now
                return "spam", "Sending the exact same message repeatedly (slowmode farming)"

            if len(norm) >= 4:
                sim_ab = difflib.SequenceMatcher(None, last3[0], last3[2]).ratio()
                sim_bc = difflib.SequenceMatcher(None, last3[1], last3[2]).ratio()
                if sim_ab >= 0.88 and sim_bc >= 0.88:
                    self._last_punished_at[key] = now
                    return "spam", "Repeating nearly identical messages to farm drops"

        if len(recent_90s) >= 5 and norm:
            last5 = recent_90s[-5:]
            matches = sum(
                1
                for prev in last5
                if prev == norm or (len(norm) >= 4 and difflib.SequenceMatcher(None, prev, norm).ratio() >= 0.88)
            )
            if matches >= 4:
                self._last_punished_at[key] = now
                return "spam", "Repeated copy-paste messages (4+ times in 90s)"

        # 4) Ultra-short 1–2 char slowmode farming ('a', 'b', 'c', 'd', 'e' every 5 seconds)
        recent_50s = [txt for (ts, cid, txt, _) in buf if cid == channel_id and (now - ts) <= 50.0 and txt]
        if len(recent_50s) >= 5:
            last5_short = recent_50s[-5:]
            if all(len(t) <= 2 for t in last5_short):
                self._last_punished_at[key] = now
                return "spam", "Spamming 1–2 letter messages in a row to farm tokens"

        return None, None

    def get_recent_messages(self, guild_id: int, user_id: int, seconds: float = 20.0) -> list[tuple[int, int]]:
        now = time.time()
        return [
            (cid, mid)
            for (ts, cid, _, mid) in self._history.get((guild_id, user_id), ())
            if (now - ts) <= seconds
        ]

    def clear_user(self, guild_id: int, user_id: int) -> None:
        self._history.pop((guild_id, user_id), None)
        self._last_punished_at.pop((guild_id, user_id), None)


tracker = UserActivityTracker()


# =====================================================================
# PERSISTENT UI BUTTON FOR 1-CLICK UNMUTE IN #MOD-LOGS
# =====================================================================


def format_duration(minutes: int) -> str:
    if minutes >= 1440 and minutes % 1440 == 0:
        days = minutes // 1440
        return f"{days} day{'s' if days != 1 else ''}"
    if minutes >= 60 and minutes % 60 == 0:
        hrs = minutes // 60
        return f"{hrs} hour{'s' if hrs != 1 else ''}"
    return f"{minutes} minute{'s' if minutes != 1 else ''}"


class UnmuteUserButton(
    discord.ui.DynamicItem[discord.ui.Button],
    template=r"mod_unmute:(?P<user_id>[0-9]+)",
):
    """Persistent button on #mod-logs cards allowing staff to unmute a user in 1 click."""

    def __init__(self, user_id: int) -> None:
        super().__init__(
            discord.ui.Button(
                label="🔓 Unmute User",
                style=discord.ButtonStyle.success,
                custom_id=f"mod_unmute:{user_id}",
            )
        )
        self.user_id = user_id

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction,
        item: discord.ui.Button,
        match: re.Match[str],
        /,
    ) -> "UnmuteUserButton":
        return cls(int(match["user_id"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None or not isinstance(interaction.user, discord.Member):
            await interaction.followup.send("⚠️ Must be used inside a server.", ephemeral=True)
            return

        perms = interaction.user.guild_permissions
        if not (perms.administrator or perms.moderate_members):
            await interaction.followup.send("🚫 You need **Timeout Members** or **Admin** permission to unmute.", ephemeral=True)
            return

        member = interaction.guild.get_member(self.user_id)
        if member is None:
            try:
                member = await interaction.guild.fetch_member(self.user_id)
            except discord.HTTPException:
                await interaction.followup.send("⚠️ User is no longer in this server.", ephemeral=True)
                return

        try:
            await member.timeout(None, reason=f"Unmuted via Mod Log button by {interaction.user}")
        except discord.Forbidden:
            await interaction.followup.send(
                "⚠️ Missing permission! Make sure the Mod Bot's role is dragged **above** regular member roles in Server Settings → Roles.",
                ephemeral=True,
            )
            return
        except discord.HTTPException as exc:
            await interaction.followup.send(f"⚠️ Failed to unmute: `{exc}`", ephemeral=True)
            return

        tracker.clear_user(interaction.guild.id, member.id)
        await interaction.followup.send(f"✅ Unmuted {member.mention}!", ephemeral=True)

        # Update button appearance on the log message
        if interaction.message is not None:
            disabled_view = discord.ui.View(timeout=None)
            disabled_view.add_item(
                discord.ui.Button(
                    label=f"Unmuted by {interaction.user.display_name}",
                    style=discord.ButtonStyle.secondary,
                    disabled=True,
                )
            )
            try:
                await interaction.message.edit(view=disabled_view)
            except discord.HTTPException:
                pass


# =====================================================================
# MOD BOT CLIENT
# =====================================================================


class AetherionModBot(discord.Client):
    def __init__(self) -> None:
        intents = discord.Intents.default()
        intents.guilds = True
        intents.messages = True
        intents.message_content = True  # Only 1 privileged switch required!
        super().__init__(intents=intents)
        self.tree = app_commands.CommandTree(self)
        # Cache invite_code -> (is_external_bool, checked_at)
        self._invite_cache: dict[tuple[int, str], tuple[bool, float]] = {}

    async def setup_hook(self) -> None:
        self.add_dynamic_items(UnmuteUserButton)
        await self.tree.sync()
        print("[SYNC] Synced global moderation slash commands.")

    async def on_ready(self) -> None:
        print("=" * 60)
        print(f"🛡️ Aetherion Mod Bot is ONLINE as {self.user} (ID: {self.user.id})")
        print(f"   • Guilds Protected : {[g.name for g in self.guilds]}")
        print(f"   • Anti-Spam        : 3 Warnings -> 1 Hour Mute (+ Escalation)")
        print(f"   • Anti-Invite      : External Discord Invites -> Delete + 7-Day Mute")
        print(f"   • Anti-Scam/Raid   : Phishing & Cross-Channel Spam -> 7-Day Mute")
        print(f"   • SQLite DB Path   : {DB_PATH}")
        print("=" * 60)
        await self.change_presence(
            activity=discord.Activity(
                type=discord.ActivityType.watching,
                name="chat for spam & server invites 🛡️",
            )
        )

    def _is_exempt(self, member: discord.Member, channel: Union[discord.abc.GuildChannel, discord.Thread]) -> bool:
        if member.bot:
            return True
        perms = member.guild_permissions
        if perms.administrator or perms.moderate_members or perms.manage_messages:
            return True

        wl = db.get_whitelist(member.guild.id)
        if channel.id in wl["channel"]:
            return True
        if isinstance(channel, discord.Thread) and channel.parent_id in wl["channel"]:
            return True
        if getattr(channel, "category_id", None) in wl["channel"]:
            return True

        member_role_ids = {r.id for r in member.roles}
        if member_role_ids & wl["role"]:
            return True
        return False

    async def _contains_external_invite(self, guild: discord.Guild, content: str) -> Optional[str]:
        explicit_codes, has_third_party, short_codes = extract_invite_candidates(content)
        if has_third_party:
            return "Third-party Discord server invite link"

        now = time.time()
        # Check explicit discord.gg / discord.com/invite codes
        for code in explicit_codes:
            cache_key = (guild.id, code.lower())
            cached = self._invite_cache.get(cache_key)
            if cached and (now - cached[1]) < 600.0:
                if cached[0]:
                    return f"External Discord invite (`discord.gg/{code}`)"
                continue

            try:
                inv = await self.fetch_invite(code, with_counts=False)
                is_external = (inv.guild is None) or (inv.guild.id != guild.id)
            except discord.NotFound:
                # Explicit discord.gg/ link to expired/unknown invite is still unauthorized invite posting
                is_external = True
            except discord.HTTPException:
                is_external = True

            self._invite_cache[cache_key] = (is_external, now)
            if is_external:
                return f"External Discord server invite (`discord.gg/{code}`)"

        # Check sneaky '.gg/code' only if Discord confirms it's a real invite to another server
        for code in short_codes:
            if code in explicit_codes:
                continue
            cache_key = (guild.id, code.lower())
            cached = self._invite_cache.get(cache_key)
            if cached and (now - cached[1]) < 600.0:
                if cached[0]:
                    return f"External Discord server invite (`.gg/{code}`)"
                continue

            try:
                inv = await self.fetch_invite(code, with_counts=False)
                is_external = (inv.guild is None) or (inv.guild.id != guild.id)
            except discord.HTTPException:
                is_external = False

            self._invite_cache[cache_key] = (is_external, now)
            if is_external:
                return f"External Discord server invite (`.gg/{code}`)"

        return None

    async def _send_mod_log(
        self,
        guild: discord.Guild,
        title: str,
        color: discord.Color,
        offender: Union[discord.Member, discord.User],
        channel_mention: str,
        reason: str,
        punishment_text: str,
        sample_content: str = "",
        include_unmute_button: bool = False,
    ) -> None:
        log_id = db.get_setting(guild.id, "mod_log_channel_id", None)
        if not log_id:
            return
        log_ch = guild.get_channel(int(log_id))
        if not isinstance(log_ch, discord.abc.Messageable):
            return

        embed = discord.Embed(
            title=title,
            color=color,
            timestamp=datetime.now(timezone.utc),
        )
        embed.set_author(name=f"{offender} ({offender.id})", icon_url=offender.display_avatar.url)
        embed.add_field(name="User", value=f"{offender.mention}", inline=True)
        embed.add_field(name="Channel", value=channel_mention, inline=True)
        embed.add_field(name="Action", value=punishment_text[:1024], inline=True)
        embed.add_field(name="Reason", value=reason[:1024], inline=False)

        if sample_content.strip():
            clean_sample = sample_content.replace("```", "'''").strip()
            if len(clean_sample) > 900:
                clean_sample = clean_sample[:900] + "…"
            embed.add_field(name="Deleted Message", value=f"```\n{clean_sample}\n```", inline=False)

        view: Optional[discord.ui.View] = None
        if include_unmute_button:
            view = discord.ui.View(timeout=None)
            view.add_item(UnmuteUserButton(offender.id))

        try:
            if view is not None:
                await log_ch.send(embed=embed, view=view)
            else:
                await log_ch.send(embed=embed)
        except discord.HTTPException as exc:
            print(f"[WARN] Could not post to mod log channel: {exc}")

    async def _safe_delete(self, message: discord.Message) -> None:
        try:
            await message.delete()
        except discord.HTTPException:
            pass

    async def _apply_timeout(
        self, member: discord.Member, minutes: int, reason: str
    ) -> tuple[bool, Optional[str]]:
        capped_minutes = max(1, min(minutes, 40320))  # Discord max timeout is 28 days
        try:
            await member.timeout(timedelta(minutes=capped_minutes), reason=reason[:500])
            return True, None
        except discord.Forbidden:
            return (
                False,
                "Bot lacks `Moderate Members` permission or its role is below this user's role!",
            )
        except discord.HTTPException as exc:
            return False, str(exc)

    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        """Catch sneaky users who send 'hi' and then edit their message into a Discord invite link!"""
        if before.content == after.content or after.guild is None or after.author.bot:
            return
        if not isinstance(after.author, discord.Member):
            return
        if self._is_exempt(after.author, after.channel):
            return
        if bool(db.get_setting(after.guild.id, "anti_invite_enabled", True)):
            inv_reason = await self._contains_external_invite(after.guild, after.content)
            if inv_reason:
                await self._punish_external_invite(after, f"{inv_reason} (edited message)")

    async def _punish_external_invite(self, message: discord.Message, reason: str) -> None:
        assert message.guild is not None and isinstance(message.author, discord.Member)
        guild = message.guild
        member = message.author
        await self._safe_delete(message)

        action_mode = str(db.get_setting(guild.id, "invite_action", "mute_1week"))
        if action_mode == "kick":
            try:
                try:
                    await member.send(
                        f"🚫 You were **kicked** from **{guild.name}** for posting an external Discord server invite."
                    )
                except discord.HTTPException:
                    pass
                await member.kick(reason=reason)
                punish_label = "👢 Kicked from Server"
                pub_text = f"🚫 {member.mention} was **kicked** for posting an external Discord server invite."
                include_unmute = False
            except discord.HTTPException as exc:
                punish_label = f"⚠️ Invite Deleted (Kick failed: {exc})"
                pub_text = f"🚫 Deleted external server invite from {member.mention}."
                include_unmute = False
            dur_mins = 0
        else:
            dur_mins = 7 * 24 * 60  # 1 week = 10,080 minutes
            ok, err = await self._apply_timeout(member, dur_mins, reason)
            if ok:
                punish_label = "🔇 Muted for **7 Days (1 Week)**"
                pub_text = f"🚫 {member.mention} has been **muted for 1 week** for posting an external Discord server invite."
                include_unmute = True
                try:
                    await member.send(
                        f"🔇 You have been **muted for 1 week** in **{guild.name}** because advertising external Discord servers is not allowed."
                    )
                except discord.HTTPException:
                    pass
            else:
                punish_label = f"⚠️ Invite Deleted (Mute failed: {err})"
                pub_text = f"🚫 Deleted external server invite from {member.mention}."
                include_unmute = False

        db.record_action(
            guild_id=guild.id,
            user_id=member.id,
            username=str(member),
            action_type="invite_block",
            duration_minutes=dur_mins,
            reason=reason,
            sample_text=message.content,
        )
        try:
            await message.channel.send(pub_text, delete_after=20)
        except discord.HTTPException:
            pass

        await self._send_mod_log(
            guild=guild,
            title="🚫 External Discord Invite Blocked",
            color=discord.Color.red(),
            offender=member,
            channel_mention=f"<#{message.channel.id}>",
            reason=reason,
            punishment_text=punish_label,
            sample_content=message.content,
            include_unmute_button=include_unmute,
        )

    async def _punish_scam_or_raid(self, message: discord.Message, reason: str) -> None:
        assert message.guild is not None and isinstance(message.author, discord.Member)
        guild = message.guild
        member = message.author
        await self._safe_delete(message)

        # Also clean up recent raid messages sent across channels in the last 20 seconds
        recent_msgs = tracker.get_recent_messages(guild.id, member.id, seconds=20.0)
        tracker.clear_user(guild.id, member.id)
        for cid, mid in recent_msgs:
            if mid == message.id:
                continue
            ch = guild.get_channel(cid)
            if isinstance(ch, discord.abc.Messageable):
                try:
                    partial = ch.get_partial_message(mid)  # type: ignore[attr-defined]
                    await partial.delete()
                except Exception:
                    pass

        days = int(db.get_setting(guild.id, "scam_mute_days", 7))
        dur_mins = days * 24 * 60
        ok, err = await self._apply_timeout(member, dur_mins, reason)
        if ok:
            punish_label = f"🔇 Muted for **{days} Days**"
            pub_text = f"🛡️ {member.mention} was **muted for {days} days** (Scam / Multi-Channel Spam Protection)."
            include_unmute = True
        else:
            punish_label = f"⚠️ Deleted Scam/Raid (Mute failed: {err})"
            pub_text = f"🛡️ Blocked scam/raid spam from {member.mention}."
            include_unmute = False

        db.record_action(
            guild_id=guild.id,
            user_id=member.id,
            username=str(member),
            action_type="scam_mute",
            duration_minutes=dur_mins,
            reason=reason,
            sample_text=message.content,
        )
        try:
            await message.channel.send(pub_text, delete_after=20)
        except discord.HTTPException:
            pass

        await self._send_mod_log(
            guild=guild,
            title="🛡️ Scam / Multi-Channel Raid Blocked",
            color=discord.Color.dark_red(),
            offender=member,
            channel_mention=f"<#{message.channel.id}>",
            reason=reason,
            punishment_text=punish_label,
            sample_content=message.content,
            include_unmute_button=include_unmute,
        )

    async def _handle_spam_violation(self, message: discord.Message, reason: str) -> None:
        assert message.guild is not None and isinstance(message.author, discord.Member)
        guild = message.guild
        member = message.author
        await self._safe_delete(message)

        max_warns = max(1, int(db.get_setting(guild.id, "max_warnings", 3)))
        strikes = db.add_warning(
            guild_id=guild.id,
            user_id=member.id,
            username=str(member),
            reason=reason,
        )

        if strikes < max_warns:
            warn_msg = (
                f"⚠️ {member.mention} — **Warning `{strikes}/{max_warns}`**: {reason}.\n"
                f"*Stop spamming or typing random letters — at `{max_warns}/{max_warns}` warnings you will be muted!*"
            )
            try:
                await message.channel.send(warn_msg, delete_after=14)
            except discord.HTTPException:
                pass

            await self._send_mod_log(
                guild=guild,
                title=f"⚠️ Auto-Mod Warning ({strikes}/{max_warns})",
                color=discord.Color.orange(),
                offender=member,
                channel_mention=f"<#{message.channel.id}>",
                reason=reason,
                punishment_text=f"Warning `{strikes}/{max_warns}` (Message Deleted)",
                sample_content=message.content,
                include_unmute_button=False,
            )
            return

        # Reached 3/3 warnings -> Auto-Mute!
        db.clear_active_warnings(guild.id, member.id)
        tracker.clear_user(guild.id, member.id)

        base_mins = max(1, int(db.get_setting(guild.id, "spam_mute_minutes", 60)))
        escalate = bool(db.get_setting(guild.id, "escalate_repeat_mutes", True))
        prior_mutes = db.count_recent_spam_mutes(guild.id, member.id, hours=24.0)

        if escalate and prior_mutes == 1:
            mute_mins = max(base_mins, 360)   # 2nd mute in 24h -> 6 hours
        elif escalate and prior_mutes >= 2:
            mute_mins = max(base_mins, 1440)  # 3rd+ mute in 24h -> 24 hours
        else:
            mute_mins = base_mins             # 1st mute -> 1 hour (60 mins)

        dur_str = format_duration(mute_mins)
        ok, err = await self._apply_timeout(
            member, mute_mins, f"Reached {max_warns}/{max_warns} spam warnings ({reason})"
        )
        db.record_action(
            guild_id=guild.id,
            user_id=member.id,
            username=str(member),
            action_type="spam_mute",
            duration_minutes=mute_mins,
            reason=f"Reached {max_warns}/{max_warns} warnings: {reason}",
            sample_text=message.content,
        )

        if ok:
            pub_text = (
                f"🔇 {member.mention} reached **`{max_warns}/{max_warns}` warnings** ({reason}) "
                f"and has been **muted for {dur_str}**!"
            )
            punish_label = f"🔇 Muted for **{dur_str}** (`{max_warns}/{max_warns}` strikes)"
            include_unmute = True
            try:
                await member.send(
                    f"🔇 You reached **{max_warns}/{max_warns} spam warnings** in **{guild.name}** and have been **muted for {dur_str}**.\n"
                    f"Reason: {reason}"
                )
            except discord.HTTPException:
                pass
        else:
            pub_text = f"⚠️ {member.mention} hit `{max_warns}/{max_warns}` warnings, but mute failed (`{err}`)."
            punish_label = f"⚠️ Mute Failed: {err}"
            include_unmute = False

        try:
            await message.channel.send(pub_text, delete_after=25)
        except discord.HTTPException:
            pass

        await self._send_mod_log(
            guild=guild,
            title=f"🔇 Spammer Auto-Muted ({dur_str})",
            color=discord.Color.red(),
            offender=member,
            channel_mention=f"<#{message.channel.id}>",
            reason=f"Hit {max_warns}/{max_warns} strikes — latest: {reason}",
            punishment_text=punish_label,
            sample_content=message.content,
            include_unmute_button=include_unmute,
        )

    async def on_message(self, message: discord.Message) -> None:
        if message.author.bot or message.guild is None or message.webhook_id is not None:
            return
        if not isinstance(message.author, discord.Member):
            return
        if self._is_exempt(message.author, message.channel):
            return

        guild_id = message.guild.id
        content = message.content or ""

        # 1) External Discord Server Invite Filter (Highest Priority -> 1-Week Mute)
        if content and bool(db.get_setting(guild_id, "anti_invite_enabled", True)):
            inv_reason = await self._contains_external_invite(message.guild, content)
            if inv_reason:
                await self._punish_external_invite(message, inv_reason)
                return

        # 2) Phishing / Scam Bait Pattern Filter (7-Day Mute)
        if content and bool(db.get_setting(guild_id, "anti_scam_enabled", True)):
            if SCAM_PHISHING_RE.search(content):
                await self._punish_scam_or_raid(message, "Suspected Nitro/Steam phishing scam link")
                return

        # 3) Rolling History Check (Cross-channel raid OR slowmode copy-paste / short-char farming)
        kind, hist_reason = tracker.record_and_analyze(
            guild_id=guild_id,
            user_id=message.author.id,
            channel_id=message.channel.id,
            message_id=message.id,
            content=content,
        )
        if kind == "raid" and bool(db.get_setting(guild_id, "anti_scam_enabled", True)):
            await self._punish_scam_or_raid(message, hist_reason or "Cross-channel spam raid")
            return

        if not bool(db.get_setting(guild_id, "anti_spam_enabled", True)):
            return

        if kind == "spam" and hist_reason:
            await self._handle_spam_violation(message, hist_reason)
            return

        # 4) Single-Message Gibberish / Flood Check ('a a a a a a', 'aaaaaaaa', 'asdfghjkl')
        mention_count = len(message.raw_mentions) + len(message.raw_role_mentions)
        single_reason = check_single_message_spam(content, mention_count)
        if single_reason:
            tracker._last_punished_at[(guild_id, message.author.id)] = time.time()
            await self._handle_spam_violation(message, single_reason)


bot = AetherionModBot()


@bot.tree.error
async def on_app_command_error(
    interaction: discord.Interaction, error: app_commands.AppCommandError
) -> None:
    print(f"[ERROR] Slash command /{interaction.command.name if interaction.command else '?'} failed:")
    traceback.print_exception(type(error), error, error.__traceback__)
    err_msg = f"⚠️ Command error: `{error}`"
    try:
        if interaction.response.is_done():
            await interaction.followup.send(err_msg, ephemeral=True)
        else:
            await interaction.response.send_message(err_msg, ephemeral=True)
    except discord.HTTPException:
        pass


# =====================================================================
# MODERATION SLASH COMMANDS
# =====================================================================


@bot.tree.command(name="modstatus", description="[Mod] View Auto-Mod settings, whitelists, and recent punishments")
@app_commands.default_permissions(moderate_members=True)
async def modstatus_cmd(interaction: discord.Interaction) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        await interaction.followup.send("⚠️ Server-only command.", ephemeral=True)
        return

    gid = interaction.guild.id
    cfg = db.get_guild_settings(gid)
    wl = db.get_whitelist(gid)
    recent = db.get_recent_guild_actions(gid, limit=8)

    log_ch = f"<#{cfg['mod_log_channel_id']}>" if cfg.get("mod_log_channel_id") else "*Not set (`/setmodlog`)*"
    inv_act = "1-Week Mute (`7d`)" if cfg.get("invite_action") == "mute_1week" else "Kick from Server"
    esc_txt = "On (`1h → 6h → 24h`)" if cfg.get("escalate_repeat_mutes") else "Off"

    embed = discord.Embed(title="🛡️ Aetherion Auto-Mod Dashboard", color=discord.Color.blurple())
    embed.add_field(
        name="⚙️ Active Protections",
        value=(
            f"• Anti-Spam / Anti-Gibberish: **`{'ON' if cfg['anti_spam_enabled'] else 'OFF'}`**\n"
            f"• Spam Punishment: **`{cfg['max_warnings']}` warnings → `{format_duration(int(cfg['spam_mute_minutes']))}` mute**\n"
            f"• Repeat Offender Escalation: **{esc_txt}**\n"
            f"• Warning Expiry: **`{cfg['warning_decay_hours']}h`**\n"
            f"• External Invite Blocker: **`{'ON' if cfg['anti_invite_enabled'] else 'OFF'}`** → **{inv_act}**\n"
            f"• Scam / Raid Blocker: **`{'ON' if cfg['anti_scam_enabled'] else 'OFF'}`** → **`{cfg['scam_mute_days']}d` mute**\n"
            f"• Mod Log Channel: {log_ch}"
        )[:1024],
        inline=False,
    )

    ch_list = ", ".join(f"<#{cid}>" for cid in list(wl["channel"])[:10]) or "None"
    role_list = ", ".join(f"<@&{rid}>" for rid in list(wl["role"])[:10]) or "None"
    embed.add_field(
        name="✅ Whitelisted (Bypass Auto-Mod)",
        value=f"• **Channels:** {ch_list}\n• **Roles:** {role_list}"[:1024],
        inline=False,
    )

    if recent:
        lines = []
        used = 0
        for r in recent:
            ts = int(r["created_at"] or 0)
            dur = f" (`{format_duration(int(r['duration_minutes']))}`)" if r["duration_minutes"] else ""
            line = f"• <@{r['user_id']}> — **{r['action_type']}**{dur} (<t:{ts}:R>)"
            if used + len(line) + 1 > 980:
                break
            lines.append(line)
            used += len(line) + 1
        embed.add_field(name="📋 Recent Mod Actions", value="\n".join(lines), inline=False)
    else:
        embed.add_field(name="📋 Recent Mod Actions", value="*No punishments logged yet.*", inline=False)

    await interaction.followup.send(embed=embed, ephemeral=True)


@bot.tree.command(name="setmodlog", description="[Admin] Set the staff channel where spam mutes, deleted invites & Unmute buttons appear")
@app_commands.default_permissions(administrator=True)
async def setmodlog_cmd(
    interaction: discord.Interaction,
    channel: Optional[discord.TextChannel] = None,
) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        await interaction.followup.send("⚠️ Server-only command.", ephemeral=True)
        return

    if channel is None:
        db.set_setting(interaction.guild.id, "mod_log_channel_id", None)
        await interaction.followup.send("📋 Mod log channel disabled.", ephemeral=True)
    else:
        db.set_setting(interaction.guild.id, "mod_log_channel_id", channel.id)
        await interaction.followup.send(
            f"✅ Mod logs (with 1-click **🔓 Unmute** buttons) will now post in {channel.mention}!",
            ephemeral=True,
        )


@bot.tree.command(name="purge", description="[Mod] Bulk-delete recent spam messages in this channel")
@app_commands.default_permissions(manage_messages=True)
@app_commands.describe(
    amount="Number of messages to delete (1 to 100)",
    user="Optional: only delete messages sent by this specific user",
)
async def purge_cmd(
    interaction: discord.Interaction,
    amount: app_commands.Range[int, 1, 100],
    user: Optional[discord.Member] = None,
) -> None:
    await interaction.response.defer(ephemeral=True)
    if not isinstance(interaction.channel, (discord.TextChannel, discord.VoiceChannel, discord.Thread)):
        await interaction.followup.send("⚠️ Cannot purge messages in this channel type.", ephemeral=True)
        return

    try:
        if user is not None:
            deleted = await interaction.channel.purge(limit=amount, check=lambda m: m.author.id == user.id)
            target_txt = f" from {user.mention}"
        else:
            deleted = await interaction.channel.purge(limit=amount)
            target_txt = ""
    except discord.Forbidden:
        await interaction.followup.send("⚠️ Bot needs `Manage Messages` & `Read Message History` permissions!", ephemeral=True)
        return
    except discord.HTTPException as exc:
        await interaction.followup.send(f"⚠️ Purge error: `{exc}`", ephemeral=True)
        return

    await interaction.followup.send(
        f"🧹 Purged **{len(deleted)}** message(s){target_txt}!",
        ephemeral=True,
    )


@bot.tree.command(name="warn", description="[Mod] Manually warn a user (auto-mutes at 3/3 warnings)")
@app_commands.default_permissions(moderate_members=True)
async def warn_cmd(
    interaction: discord.Interaction,
    user: discord.Member,
    reason: str = "Spamming / breaking chat rules",
) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    if user.bot or user.guild_permissions.administrator:
        await interaction.followup.send("⚠️ Cannot warn bots or Administrators.", ephemeral=True)
        return

    gid = interaction.guild.id
    max_warns = max(1, int(db.get_setting(gid, "max_warnings", 3)))
    strikes = db.add_warning(gid, user.id, str(user), reason, moderator_id=interaction.user.id)

    if strikes >= max_warns:
        db.clear_active_warnings(gid, user.id)
        mute_mins = max(1, int(db.get_setting(gid, "spam_mute_minutes", 60)))
        dur_str = format_duration(mute_mins)
        ok, err = await bot._apply_timeout(user, mute_mins, f"Reached {max_warns}/{max_warns} warnings ({reason})")
        db.record_action(gid, user.id, str(user), "manual_warn_mute", mute_mins, reason)
        if ok:
            await interaction.followup.send(
                f"🔇 {user.mention} hit **`{strikes}/{max_warns}` warnings** and was **muted for {dur_str}**!",
                ephemeral=True,
            )
            await bot._send_mod_log(
                guild=interaction.guild,
                title=f"🔇 User Muted at {max_warns}/{max_warns} Warnings",
                color=discord.Color.red(),
                offender=user,
                channel_mention=f"Manual warn by {interaction.user.mention}",
                reason=reason,
                punishment_text=f"Muted for **{dur_str}**",
                include_unmute_button=True,
            )
        else:
            await interaction.followup.send(f"⚠️ Reached `{strikes}/{max_warns}`, but mute failed: `{err}`", ephemeral=True)
    else:
        await interaction.followup.send(
            f"⚠️ Warned {user.mention} (**`{strikes}/{max_warns}`**) — Reason: *{reason}*",
            ephemeral=True,
        )
        try:
            await user.send(
                f"⚠️ You received **Warning {strikes}/{max_warns}** in **{interaction.guild.name}**: {reason}"
            )
        except discord.HTTPException:
            pass


@bot.tree.command(name="warnings", description="[Mod] Check a user's active warnings and punishment history")
@app_commands.default_permissions(moderate_members=True)
async def warnings_cmd(interaction: discord.Interaction, user: discord.Member) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    gid = interaction.guild.id
    max_warns = int(db.get_setting(gid, "max_warnings", 3))
    warns = db.get_active_warnings(gid, user.id)
    actions = db.get_user_actions(gid, user.id, limit=8)

    embed = discord.Embed(
        title=f"📋 Mod Record — {user.display_name}",
        description=f"**Active Warnings:** `{len(warns)} / {max_warns}`",
        color=discord.Color.orange() if warns else discord.Color.green(),
    )
    if warns:
        w_lines = [f"• <t:{int(w['created_at'])}:R> — {w['reason'][:120]}" for w in warns[:8]]
        embed.add_field(name="⚠️ Active Strikes", value="\n".join(w_lines)[:1024], inline=False)
    if actions:
        a_lines = []
        for a in actions[:8]:
            dur = f" (`{format_duration(int(a['duration_minutes']))}`)" if a["duration_minutes"] else ""
            a_lines.append(f"• <t:{int(a['created_at'])}:R> — **{a['action_type']}**{dur}: {a['reason'][:90]}")
        embed.add_field(name="🔇 Past Punishments", value="\n".join(a_lines)[:1024], inline=False)

    await interaction.followup.send(embed=embed, ephemeral=True)


@bot.tree.command(name="clearwarns", description="[Mod] Clear all active warnings for a user")
@app_commands.default_permissions(moderate_members=True)
async def clearwarns_cmd(interaction: discord.Interaction, user: discord.Member) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    cleared = db.clear_active_warnings(interaction.guild.id, user.id)
    tracker.clear_user(interaction.guild.id, user.id)
    await interaction.followup.send(
        f"✅ Cleared **{cleared}** active warning(s) for {user.mention}.",
        ephemeral=True,
    )


@bot.tree.command(name="mute", description="[Mod] Timeout (mute) a user for a custom number of minutes/hours/days")
@app_commands.default_permissions(moderate_members=True)
@app_commands.describe(
    user="Member to mute",
    duration="Choose a preset mute duration",
    reason="Reason for the mute",
)
async def mute_cmd(
    interaction: discord.Interaction,
    user: discord.Member,
    duration: Literal["10m", "1h", "6h", "24h", "7d"] = "1h",
    reason: str = "Muted by moderator",
) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    if user.guild_permissions.administrator:
        await interaction.followup.send("⚠️ Cannot timeout an Administrator.", ephemeral=True)
        return

    dur_map = {"10m": 10, "1h": 60, "6h": 360, "24h": 1440, "7d": 10080}
    mins = dur_map[duration]
    dur_str = format_duration(mins)

    ok, err = await bot._apply_timeout(user, mins, f"{reason} (by {interaction.user})")
    if not ok:
        await interaction.followup.send(f"⚠️ Could not mute user: `{err}`", ephemeral=True)
        return

    db.record_action(interaction.guild.id, user.id, str(user), "manual_mute", mins, reason)
    await interaction.followup.send(
        f"🔇 Muted {user.mention} for **{dur_str}** — Reason: *{reason}*",
        ephemeral=True,
    )
    await bot._send_mod_log(
        guild=interaction.guild,
        title=f"🔇 Manual Mute ({dur_str})",
        color=discord.Color.red(),
        offender=user,
        channel_mention=f"By {interaction.user.mention}",
        reason=reason,
        punishment_text=f"Muted for **{dur_str}**",
        include_unmute_button=True,
    )


@bot.tree.command(name="unmute", description="[Mod] Remove timeout (unmute) from a user immediately")
@app_commands.default_permissions(moderate_members=True)
async def unmute_cmd(interaction: discord.Interaction, user: discord.Member) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    try:
        await user.timeout(None, reason=f"Unmuted by {interaction.user}")
    except discord.HTTPException as exc:
        await interaction.followup.send(f"⚠️ Failed to unmute: `{exc}`", ephemeral=True)
        return

    tracker.clear_user(interaction.guild.id, user.id)
    await interaction.followup.send(f"🔓 Unmuted {user.mention}!", ephemeral=True)


@bot.tree.command(name="whitelist", description="[Admin] Exempt a channel or role from Auto-Mod & Invite Blocker")
@app_commands.default_permissions(administrator=True)
async def whitelist_cmd(
    interaction: discord.Interaction,
    action: Literal["add", "remove", "list"],
    channel: Optional[Union[discord.TextChannel, discord.VoiceChannel, discord.CategoryChannel]] = None,
    role: Optional[discord.Role] = None,
) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    gid = interaction.guild.id

    if action == "list" or (channel is None and role is None):
        wl = db.get_whitelist(gid)
        ch_str = ", ".join(f"<#{c}>" for c in wl["channel"]) or "None"
        ro_str = ", ".join(f"<@&{r}>" for r in wl["role"]) or "None"
        await interaction.followup.send(
            f"✅ **Whitelisted Channels:** {ch_str}\n✅ **Whitelisted Roles:** {ro_str}",
            ephemeral=True,
        )
        return

    msgs = []
    if channel is not None:
        if action == "add":
            db.add_whitelist(gid, "channel", channel.id)
            msgs.append(f"Added channel <#{channel.id}> to whitelist.")
        else:
            db.remove_whitelist(gid, "channel", channel.id)
            msgs.append(f"Removed channel <#{channel.id}> from whitelist.")
    if role is not None:
        if action == "add":
            db.add_whitelist(gid, "role", role.id)
            msgs.append(f"Added role {role.mention} to whitelist.")
        else:
            db.remove_whitelist(gid, "role", role.id)
            msgs.append(f"Removed role {role.mention} from whitelist.")

    await interaction.followup.send("✅ " + " ".join(msgs), ephemeral=True)


@bot.tree.command(name="automod", description="[Admin] Customize Auto-Mod warnings, mute durations, and invite punishment")
@app_commands.default_permissions(administrator=True)
@app_commands.describe(
    anti_spam="Enable or disable spam & gibberish detection",
    anti_invite="Enable or disable external Discord server invite blocker",
    anti_scam="Enable or disable phishing & cross-channel raid blocker",
    max_warnings="How many warnings before auto-mute (default: 3)",
    spam_mute_minutes="Mute duration in minutes at max warnings (default: 60 = 1 hour)",
    invite_action="Punishment for external server invites: mute_1week (default) or kick",
    escalate_repeat_mutes="Escalate repeat mutes in 24h (1h -> 6h -> 24h)",
)
async def automod_cmd(
    interaction: discord.Interaction,
    anti_spam: Optional[bool] = None,
    anti_invite: Optional[bool] = None,
    anti_scam: Optional[bool] = None,
    max_warnings: Optional[app_commands.Range[int, 1, 10]] = None,
    spam_mute_minutes: Optional[app_commands.Range[int, 1, 10080]] = None,
    invite_action: Optional[Literal["mute_1week", "kick"]] = None,
    escalate_repeat_mutes: Optional[bool] = None,
) -> None:
    await interaction.response.defer(ephemeral=True)
    if interaction.guild is None:
        return
    gid = interaction.guild.id

    if anti_spam is not None:
        db.set_setting(gid, "anti_spam_enabled", anti_spam)
    if anti_invite is not None:
        db.set_setting(gid, "anti_invite_enabled", anti_invite)
    if anti_scam is not None:
        db.set_setting(gid, "anti_scam_enabled", anti_scam)
    if max_warnings is not None:
        db.set_setting(gid, "max_warnings", max_warnings)
    if spam_mute_minutes is not None:
        db.set_setting(gid, "spam_mute_minutes", spam_mute_minutes)
    if invite_action is not None:
        db.set_setting(gid, "invite_action", invite_action)
    if escalate_repeat_mutes is not None:
        db.set_setting(gid, "escalate_repeat_mutes", escalate_repeat_mutes)

    cfg = db.get_guild_settings(gid)
    await interaction.followup.send(
        f"✅ **Auto-Mod Settings Updated!**\n"
        f"• Anti-Spam: **`{cfg['anti_spam_enabled']}`** (`{cfg['max_warnings']}` warnings → `{format_duration(int(cfg['spam_mute_minutes']))}` mute)\n"
        f"• Escalate Repeat Mutes: **`{cfg['escalate_repeat_mutes']}`**\n"
        f"• External Invite Blocker: **`{cfg['anti_invite_enabled']}`** → **`{cfg['invite_action']}`**\n"
        f"• Scam / Raid Blocker: **`{cfg['anti_scam_enabled']}`**",
        ephemeral=True,
    )


def run_bot() -> None:
    token = (
        os.getenv("DISCORD_TOKEN")
        or os.getenv("BOT_TOKEN")
        or os.getenv("TOKEN")
        or ""
    ).strip()
    if not token or token == "YOUR_BOT_TOKEN_HERE":
        print("=" * 65)
        print("[ERROR] Missing Discord Bot Token!")
        print("Add BOT_TOKEN (or DISCORD_TOKEN) in Bothost.ru Environment Variables!")
        print("=" * 65)
        sys.exit(1)

    try:
        bot.run(token)
    except discord.PrivilegedIntentsRequired:
        print("=" * 70)
        print("[ERROR] 'MESSAGE CONTENT INTENT' is NOT enabled for your Mod Bot!")
        print("Fix this in 10 seconds:")
        print("  1. Open https://discord.com/developers/applications")
        print("  2. Click your Mod Bot -> 'Bot' tab on the left")
        print("  3. Scroll down to 'Privileged Gateway Intents'")
        print("  4. Turn ON 'MESSAGE CONTENT INTENT' and click Save Changes!")
        print("=" * 70)
        sys.exit(1)


if __name__ == "__main__":
    run_bot()
