
const express = require("express");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const {
  Client,
  GatewayIntentBits,
  ActionRowBuilder,
  ButtonBuilder,
  ButtonStyle,
  Events
} = require("discord.js");

const app = express();

app.use(express.json({ limit: "100kb" }));

const TOKEN = process.env.DISCORD_BOT_TOKEN;
const API_KEY = process.env.BRIDGE_API_KEY;

const PORT = process.env.PORT || 3000;

const DATA_DIR = process.env.DATA_DIR || "/data";

const QUEUE_FILE = path.join(
  DATA_DIR,
  "decisions.json"
);

const ALLOWED_CHANNELS = new Set(
  (process.env.ALLOWED_CHANNEL_IDS || "")
    .split(",")
    .map(s => s.trim())
    .filter(Boolean)
);

const REVIEWERS = new Set(
  (process.env.DISCORD_REVIEWERS_TL || "")
    .split(",")
    .map(s => s.trim())
    .filter(Boolean)
);

if (!TOKEN || !API_KEY || API_KEY.length < 32) {
  throw new Error("Missing or invalid credentials.");
}

if (!ALLOWED_CHANNELS.size || !REVIEWERS.size) {
  throw new Error("Missing channels or reviewers.");
}

fs.mkdirSync(DATA_DIR, { recursive: true });

let decisions = fs.existsSync(QUEUE_FILE)
  ? JSON.parse(fs.readFileSync(QUEUE_FILE, "utf8"))
  : [];

function saveDecisions(next) {

  const temporary = QUEUE_FILE + ".tmp";

  fs.writeFileSync(
    temporary,
    JSON.stringify(next),
    { mode: 0o600 }
  );

  fs.renameSync(temporary, QUEUE_FILE);

  decisions = next;

}

const client = new Client({
  intents: [GatewayIntentBits.Guilds]
});

function authenticate(req, res, next) {

  const supplied = Buffer.from(
    req.get("x-bridge-key") || ""
  );

  const expected = Buffer.from(API_KEY);

  if (
    supplied.length !== expected.length ||
    !crypto.timingSafeEqual(supplied, expected)
  ) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();

}

function sign(value) {

  return crypto
    .createHmac("sha256", API_KEY)
    .update(value)
    .digest("hex")
    .slice(0, 16);

}

function buttonId(action, id, version) {

  const value = [
    "ch",
    action,
    id,
    version
  ].join(":");

  return value + ":" + sign(value);

}

app.get("/health", (req, res) => {

  res.status(client.isReady() ? 200 : 503).json({
    service: "centralhub-discord-bridge",
    discord: client.isReady()
      ? "connected"
      : "connecting"
  });

});

app.use("/api", authenticate);

app.get("/api/identity", (req, res) => {

  if (!client.isReady()) {
    return res.status(503).json({
      error: "Discord not ready"
    });
  }

  res.json({
    id: client.user.id,
    username: client.user.username,
    guilds: client.guilds.cache.map(guild => ({
      id: guild.id,
      name: guild.name
    }))
  });

});

app.get("/api/channels/:id", async (req, res) => {

  try {

    const id = req.params.id;

    if (!ALLOWED_CHANNELS.has(id)) {
      return res.status(403).json({
        error: "Channel not allowed"
      });
    }

    const channel = await client.channels.fetch(id);

    if (!channel || !channel.isTextBased()) {
      return res.status(404).json({
        error: "Text channel not found"
      });
    }

    res.json({
      id: channel.id,
      name: channel.name,
      guild_id: channel.guildId
    });

  } catch (error) {

    res.status(502).json({
      error: error.message
    });

  }

});

app.post("/api/notify", async (req, res) => {

  try {

    const {
      channelId,
      content,
      contentId,
      version,
      approval,
      previewUrl,
      nonce
    } = req.body;

    if (!ALLOWED_CHANNELS.has(String(channelId))) {
      return res.status(403).json({
        error: "Channel not allowed"
      });
    }

    if (
      typeof content !== "string" ||
      !content.trim()
    ) {
      return res.status(400).json({
        error: "Content is required"
      });
    }

    const channel = await client.channels.fetch(
      String(channelId)
    );

    if (!channel || !channel.isSendable()) {
      return res.status(400).json({
        error: "Channel is not sendable"
      });
    }

    const components = [];

    if (approval === true) {

      if (
        !/^CH-TL-\d{6}-[A-Z0-9]{8}$/.test(
          String(contentId)
        ) ||
        !Number.isSafeInteger(Number(version)) ||
        Number(version) < 1
      ) {
        return res.status(400).json({
          error: "Invalid content ID or version"
        });
      }

      const buttons = new ActionRowBuilder()
        .addComponents(

          new ButtonBuilder()
            .setCustomId(
              buttonId(
                "approve",
                contentId,
                version
              )
            )
            .setLabel("Approve")
            .setStyle(ButtonStyle.Success),

          new ButtonBuilder()
            .setCustomId(
              buttonId(
                "revision",
                contentId,
                version
              )
            )
            .setLabel("Request Revision")
            .setStyle(ButtonStyle.Danger)

        );

      if (
        typeof previewUrl === "string" &&
        /^https:\/\//i.test(previewUrl) &&
        previewUrl.length <= 512
      ) {

        buttons.addComponents(

          new ButtonBuilder()
            .setLabel("View Content")
            .setURL(previewUrl)
            .setStyle(ButtonStyle.Link)

        );

      }

      components.push(buttons);

    }

    const payload = {

      content: content.slice(0, 2000),

      components,

      allowedMentions: {
        parse: []
      }

    };

    if (nonce) {

      payload.nonce = String(nonce).slice(0, 24);

      payload.enforceNonce = true;

    }

    const message = await channel.send(payload);

    res.json({

      id: message.id,

      channel_id: channel.id,

      guild_id: channel.guildId,

      url: message.url

    });

  } catch (error) {

    console.error("Notification failed:", error.message);

    res.status(502).json({
      error: error.message
    });

  }

});

client.on(Events.InteractionCreate, async interaction => {

  if (!interaction.isButton()) return;

  if (!interaction.customId.startsWith("ch:")) return;

  try {

    if (
      !ALLOWED_CHANNELS.has(interaction.channelId) ||
      !REVIEWERS.has(interaction.user.id)
    ) {

      return await interaction.reply({
        content:
          "You are not authorized to approve this content.",
        ephemeral: true
      });

    }

    const parts = interaction.customId.split(":");

    const [prefix, action, contentId, version, signature]
      = parts;

    const unsigned = parts.slice(0, 4).join(":");

    if (
      parts.length !== 5 ||
      sign(unsigned) !== signature ||
      !["approve", "revision"].includes(action)
    ) {

      return await interaction.reply({
        content: "Invalid approval request.",
        ephemeral: true
      });

    }

    await interaction.deferReply({
      ephemeral: true
    });

    const existing = decisions.find(item =>

      item.contentId === contentId &&
      item.version === Number(version)

    );

    if (existing) {

      return await interaction.editReply({
        content:
          "A decision has already been submitted " +
          "for this content version."
      });

    }

    const decision = {

      eventId: interaction.id,

      brand: "TL",

      contentId,

      version: Number(version),

      decision: action === "approve"
        ? "Approved"
        : "Revision Requested",

      reviewerId: interaction.user.id,

      reviewerName: interaction.user.username,

      channelId: interaction.channelId,

      messageId: interaction.message.id,

      messageUrl: interaction.message.url,

      timestamp: new Date().toISOString(),

      status: "pending"

    };

    saveDecisions([...decisions, decision]);

    await interaction.editReply({

      content: action === "approve"

        ? "Approval submitted. CentralHub will update shortly."

        : "Revision request submitted. Please reply to the " +
          "original content message with your revision notes."

    });

  } catch (error) {

    console.error("Interaction failed:", error.message);

    const message = {
      content:
        "Unable to confirm the decision. " +
        "Please contact the VirtuaOp team."
    };

    if (interaction.deferred || interaction.replied) {

      await interaction.editReply(message)
        .catch(() => {});

    } else {

      await interaction.reply({
        ...message,
        ephemeral: true
      }).catch(() => {});

    }

  }

});

app.get("/api/decisions", (req, res) => {

  res.json(

    decisions
      .filter(item => item.status === "pending")
      .slice(0, 100)

  );

});

app.post("/api/decisions/ack", async (req, res) => {

  const { eventId, outcome } = req.body;

  if (!["applied", "rejected"].includes(outcome)) {

    return res.status(400).json({
      error: "Invalid outcome"
    });

  }

  const record = decisions.find(
    item => item.eventId === eventId
  );

  if (!record) {

    return res.status(404).json({
      error: "Decision not found"
    });

  }

  if (
    record.status !== "pending" &&
    record.status !== outcome
  ) {

    return res.status(409).json({
      error: "Conflicting outcome"
    });

  }

  try {

    saveDecisions(
      decisions.map(item =>
        item.eventId === eventId
          ? { ...item, status: outcome }
          : item
      )
    );

    const channel = await client.channels.fetch(
      record.channelId
    );

    const message = await channel.messages.fetch(
      record.messageId
    );

    if (outcome === "applied") {

      const label = record.decision === "Approved"
        ? "APPROVED"
        : "REVISION REQUESTED";

      await message.edit({

        content: (
          message.content
            .replace(
              /\n\n\*\*CentralHub:.*\*\*$/s,
              ""
            )
            .slice(0, 1850) +
          "\n\n**CentralHub: " + label + "**"
        ),

        components: [],

        allowedMentions: {
          parse: []
        }

      });

    } else {

      await message.edit({
        components: []
      });

    }

    res.json({
      success: true,
      outcome
    });

  } catch (error) {

    console.error("Acknowledgment:", error.message);

    res.status(502).json({
      error: error.message
    });

  }

});

client.once(Events.ClientReady, bot => {

  console.log(
    "DISCORD CONNECTED | " + bot.user.tag
  );

  console.log(
    "CONNECTED SERVERS | " + bot.guilds.cache.size
  );

});

app.listen(PORT, "0.0.0.0", () => {

  console.log(
    "CENTRALHUB BRIDGE RUNNING | PORT " + PORT
  );

});

client.login(TOKEN).catch(error => {

  console.error(
    "Discord login failed:",
    error.message
  );

  process.exit(1);

});
