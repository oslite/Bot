import discord
from discord import app_commands
import os
import time
import random
import string
import hashlib
from collections import defaultdict
from aiohttp import web
from dotenv import load_dotenv
import db

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

TOKEN = os.getenv("DISCORD_TOKEN", "")
GUILD_ID = int(os.getenv("GUILD_ID", "0"))
ADMIN_ROLE = os.getenv("ADMIN_ROLE", "Admin")
AUTH_PORT = int(os.getenv("PORT", os.getenv("AUTH_PORT", "7331")))
SERVER_HOST = os.getenv("SERVER_HOST", "0.0.0.0")
BASE_EXE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "base.exe")
BUILDS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "builds")
KEY_MARKER = b"################################"

os.makedirs(BUILDS_DIR, exist_ok=True)

_rate_limit = defaultdict(list)
RATE_WINDOW = 60
RATE_MAX = 5


def random_exe_name():
    words = ["runtime", "update", "service", "helper", "agent", "setup", "client", "host"]
    suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))
    return f"{random.choice(words)}_{suffix}.exe"


def patch_exe(key):
    if not os.path.exists(BASE_EXE):
        return None
    with open(BASE_EXE, "rb") as f:
        data = f.read()
    idx = data.find(KEY_MARKER)
    if idx == -1:
        return None
    padded = key.encode().ljust(32, b"\x00")
    data = data[:idx] + padded + data[idx + 32:]
    name = random_exe_name()
    out = os.path.join(BUILDS_DIR, name)
    with open(out, "wb") as f:
        f.write(data)
    return out, name


intents = discord.Intents.default()
client = discord.Client(intents=intents)
tree = app_commands.CommandTree(client)


@tree.command(name="redeem", description="Redeem an access key (DM only)")
@app_commands.describe(key="Your activation key")
async def redeem_cmd(interaction: discord.Interaction, key: str):
    if interaction.guild is not None:
        await interaction.response.send_message("DM me this command.", ephemeral=True)
        return

    key = key.strip().upper()
    info = db.lookup_key(key)

    if not info:
        await interaction.response.send_message("Invalid key.")
        return

    if info["status"] == "revoked":
        await interaction.response.send_message("This key has been revoked.")
        return

    if info["status"] == "expired":
        await interaction.response.send_message("This key has expired.")
        return

    if info["discord_id"] and info["discord_id"] != interaction.user.id:
        await interaction.response.send_message("This key belongs to someone else.")
        return

    if info["discord_id"] == interaction.user.id:
        await interaction.response.send_message("You already redeemed this key. Use `/download`.")
        return

    if info["status"] != "available":
        await interaction.response.send_message("This key is not available.")
        return

    if db.user_has_key(interaction.user.id):
        await interaction.response.send_message("You already have a key. One per user.")
        return

    db.assign_key(key, interaction.user.id)
    await interaction.response.send_message(
        f"Key redeemed. Use `/download` to get your build.\n"
        f"HWID locks on first launch. Access lasts 4 days."
    )


@tree.command(name="download", description="Download your build (DM only)")
async def download_cmd(interaction: discord.Interaction):
    if interaction.guild is not None:
        await interaction.response.send_message("DM me this command.", ephemeral=True)
        return

    status = db.get_user_status(interaction.user.id)
    if not status or status["status"] not in ("assigned", "active"):
        await interaction.response.send_message("No valid key. Redeem one first with `/redeem`.")
        return

    result = patch_exe(status["value"])
    if not result:
        await interaction.response.send_message("Build not available. Contact admin.")
        return

    path, name = result
    await interaction.response.send_message(
        "Here's your build. HWID locks on first launch.",
        file=discord.File(path, filename=name),
    )

    try:
        os.remove(path)
    except OSError:
        pass


@tree.command(name="genkeys", description="Generate keys (admin)")
@app_commands.describe(count="Number of keys")
async def genkeys_cmd(interaction: discord.Interaction, count: int = 1):
    if not interaction.guild:
        await interaction.response.send_message("Use this in the server.", ephemeral=True)
        return
    if not any(r.name == ADMIN_ROLE for r in interaction.user.roles):
        await interaction.response.send_message("No permission.", ephemeral=True)
        return
    count = max(1, min(count, 100))
    keys = db.generate_keys(count)
    text = "\n".join(f"`{k}`" for k in keys)
    await interaction.response.send_message(f"Generated {len(keys)} key(s):\n{text}", ephemeral=True)


def _check_rate(ip):
    now = time.time()
    hits = _rate_limit[ip]
    _rate_limit[ip] = [t for t in hits if now - t < RATE_WINDOW]
    if len(_rate_limit[ip]) >= RATE_MAX:
        return False
    _rate_limit[ip].append(now)
    return True


async def handle_auth(request):
    ip = request.remote or "unknown"
    if not _check_rate(ip):
        return web.json_response({"status": "rate_limited"}, status=429)

    try:
        data = await request.json()
        key = data.get("key", "").strip()
        hwid = data.get("hwid", "").strip()
    except Exception:
        return web.json_response({"status": "error"}, status=400)

    if not key or not hwid or len(key) > 64 or len(hwid) > 128:
        return web.json_response({"status": "error"}, status=400)

    result = db.auth_check(key, hwid)
    code = 200 if result["status"] == "ok" else 403
    return web.json_response(result, status=code)


async def handle_health(request):
    return web.json_response({"status": "alive", "time": int(time.time())})


async def start_web_server():
    app = web.Application()
    app.router.add_post("/auth", handle_auth)
    app.router.add_get("/health", handle_health)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, SERVER_HOST, AUTH_PORT)
    await site.start()
    print(f"Auth server on port {AUTH_PORT}")


@client.event
async def on_ready():
    tree.copy_global_to(guild=discord.Object(id=GUILD_ID))
    await tree.sync(guild=discord.Object(id=GUILD_ID))
    await tree.sync()
    await start_web_server()
    print(f"Bot ready: {client.user}")


def main():
    if not TOKEN:
        print("Set DISCORD_TOKEN in .env")
        return
    db.initialize()
    keys_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.txt")
    loaded = db.load_keys_file(keys_file)
    if loaded:
        print(f"Loaded {loaded} new keys from keys.txt")

    if os.path.exists(BASE_EXE):
        size = os.path.getsize(BASE_EXE)
        with open(BASE_EXE, "rb") as f:
            data = f.read()
        has_marker = KEY_MARKER in data
        print(f"base.exe: {size} bytes, marker present: {has_marker}")
    else:
        print(f"WARNING: base.exe NOT FOUND at {BASE_EXE}")

    client.run(TOKEN)


if __name__ == "__main__":
    main()
