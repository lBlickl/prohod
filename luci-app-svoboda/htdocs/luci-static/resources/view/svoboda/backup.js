"use strict";
"require baseclass";
"require form";
"require ui";
"require rpc";

// Import/export of Prohod UCI settings through /usr/bin/svoboda export_config and
// import_config via rpcd file.exec (granted only by the write ACL). rpcd's file.exec takes
// "params" and has no stdin: pasted UCI goes through a mode-0600 temp file (--from-file),
// never through command-line arguments (which leak to ps) and is removed right after.
const PROHOD_BIN = "/usr/bin/svoboda";
const IMPORT_TMP_PATH = "/tmp/svoboda-import.uci";
const IMPORT_TMP_MODE = 384;
const IMPORT_SOURCES = [
  { value: "auto", label: "Auto-detect format" },
  { value: "prohod", label: "Prohod / podkop-experimental" },
  { value: "podkop", label: "Podkop 0.7" },
  { value: "forkop", label: "Forkop (Podkop Plus)" },
];

function normalizeExecReply(reply) {
  if (typeof reply === "number") {
    return { code: reply, stdout: "", stderr: "RPC error " + reply };
  }
  if (!reply || typeof reply !== "object") {
    return { code: -1, stdout: "", stderr: _("Empty RPC answer") };
  }
  return {
    code: typeof reply.code === "number" ? reply.code : 0,
    stdout: typeof reply.stdout === "string" ? reply.stdout : "",
    stderr: typeof reply.stderr === "string" ? reply.stderr : "",
  };
}

function parseImportReply(reply) {
  const normalized = normalizeExecReply(reply);
  const text = normalized.stdout.trim();
  if (!text) {
    throw new Error(
      normalized.stderr ||
        _("The backend gave no JSON answer for the import call"),
    );
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new Error(
      _("The import answer is not valid JSON: ") +
        (normalized.stderr || text.slice(0, 200)),
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(_("Unexpected JSON shape in the import answer"));
  }
  return parsed;
}

function descriptorKey(descriptor) {
  const kind = descriptor.kind || "text";
  const source = descriptor.source || "auto";
  const payload =
    kind === "file"
      ? String(descriptor.path || "")
      : String(descriptor.content ?? "");
  return JSON.stringify([kind, source, payload]);
}

function checkFileReply(reply, action) {
  if (typeof reply === "number" && reply !== 0) {
    throw new Error(action + " failed (RPC code " + reply + ")");
  }
  if (
    reply &&
    typeof reply === "object" &&
    typeof reply.code === "number" &&
    reply.code !== 0
  ) {
    throw new Error(action + " failed (RPC code " + reply.code + ")");
  }
  return reply;
}

function makeDefaultFileIo() {
  const rpcWrite = rpc.declare({
    object: "file",
    method: "write",
    params: ["path", "data", "mode"],
    nobatch: true,
  });
  const rpcRemove = rpc.declare({
    object: "file",
    method: "remove",
    params: ["path"],
    nobatch: true,
  });
  return {
    async write(path, data, mode) {
      checkFileReply(await rpcWrite(path, data, mode), "file.write");
    },
    async remove(path) {
      checkFileReply(await rpcRemove(path), "file.remove");
    },
  };
}

function makeBackupController(execImpl, fileIo) {
  let lastPreview = null;
  const io = fileIo || makeDefaultFileIo();

  async function runImport(descriptor, apply) {
    const args = [
      "import_config",
      "--source",
      (descriptor && descriptor.source) || "auto",
    ];
    let tmpPath = null;
    if (descriptor && descriptor.kind === "file") {
      if (!descriptor.path)
        throw new Error(_("A router source file path is required"));
      args.push("--from-file", descriptor.path);
    } else {
      const content = descriptor ? String(descriptor.content ?? "") : "";
      if (!content.trim())
        throw new Error(_("Paste or load a configuration to import first"));
      tmpPath = IMPORT_TMP_PATH;
      await io.write(tmpPath, content, IMPORT_TMP_MODE);
      args.push("--from-file", tmpPath);
    }
    if (apply) args.push("--apply");
    try {
      const raw = await execImpl(PROHOD_BIN, args);
      return parseImportReply(raw);
    } finally {
      if (tmpPath) {
        try {
          await io.remove(tmpPath);
        } catch (e) {}
      }
    }
  }

  return {
    async preview(descriptor) {
      const key = descriptorKey(descriptor || {});
      const reply = await runImport(descriptor || {}, false);
      lastPreview = { key, ok: !!(reply && reply.ok), reply };
      return reply;
    },
    canApply(descriptor) {
      return !!(
        lastPreview &&
        lastPreview.ok &&
        descriptor &&
        lastPreview.key === descriptorKey(descriptor)
      );
    },
    async apply(descriptor) {
      if (!this.canApply(descriptor)) {
        return {
          ok: false,
          applied: false,
          message: _(
            "Run Check preview for the current text and format before importing. Nothing was changed.",
          ),
        };
      }
      const reply = await runImport(descriptor, true);
      if (!reply || !reply.ok) {
        lastPreview = null;
      }
      return reply;
    },
    async exportNow() {
      const raw = normalizeExecReply(
        await execImpl(PROHOD_BIN, ["export_config"]),
      );
      if (raw.code !== 0) {
        throw new Error(
          raw.stderr || _("Failed to export settings (code ") + raw.code + ")",
        );
      }
      if (!raw.stdout.trim())
        throw new Error(_("The exported settings file is empty"));
      return raw.stdout;
    },
  };
}

function formatImportSummary(reply) {
  if (!reply || typeof reply !== "object") return _("No summary in the answer");
  const lines = [];
  const state = reply.ok
    ? reply.applied
      ? _("Import applied successfully")
      : _("Preview passed — settings were not changed")
    : _("Import was not applied");
  lines.push(state);
  if (reply.format) lines.push(_("Format") + ": " + String(reply.format));
  if (reply.rules !== undefined)
    lines.push(
      _("Rules") +
        ": " +
        String(reply.rules) +
        (reply.previous_rules !== undefined
          ? " (" + _("was") + " " + String(reply.previous_rules) + ")"
          : ""),
    );
  if (reply.sources !== undefined)
    lines.push(
      _("Sources") +
        ": " +
        String(reply.sources) +
        (reply.previous_sources !== undefined
          ? " (" + _("was") + " " + String(reply.previous_sources) + ")"
          : ""),
    );
  if (reply.members !== undefined)
    lines.push(_("Server rows") + ": " + String(reply.members));
  if (reply.dns_rules)
    lines.push(_("DNS rules") + ": " + String(reply.dns_rules));
  if (reply.servers)
    lines.push(_("VPN servers") + ": " + String(reply.servers));
  if (reply.message) lines.push(String(reply.message));
  if (reply.rolled_back)
    lines.push(
      _("Previous settings were restored automatically") +
        (reply.restore_applied
          ? " " + _("and re-applied on the running daemon") + "."
          : "."),
    );
  if (reply.backup_file)
    lines.push(
      _("Backup of previous settings on router") +
        ": " +
        String(reply.backup_file),
    );
  if (Array.isArray(reply.notes) && reply.notes.length) {
    lines.push("");
    lines.push(_("Conversion notes and items to review:"));
    reply.notes.forEach((note) => lines.push("• " + String(note)));
  }
  return lines.join("\n");
}

function exportFileName(now) {
  const d = now instanceof Date ? now : new Date();
  const iso = d.toISOString().replace(/[:.]/g, "-");
  return "prohod-backup-" + iso.slice(0, 19) + ".uci";
}

function createBackupContent(section) {
  let cachedNode = null;
  const rpcCall = rpc.declare({
    object: "file",
    method: "exec",
    params: ["command", "params", "env"],
    nobatch: true,
  });
  const execImpl = (command, args) => rpcCall(command, args, null);
  const controller = makeBackupController(execImpl, makeDefaultFileIo());

  function renderUI() {
    if (cachedNode) return cachedNode;

    const status = E(
      "pre",
      {
        class: "prohod-backup-status",
        style:
          "white-space: pre-wrap; margin-top: 1em; padding: 0.6em; border: 1px solid #ccc;",
      },
      [
        _(
          "Ready. Export a backup or paste/load a configuration to check it first.",
        ),
      ],
    );
    const summary = E(
      "pre",
      {
        class: "prohod-backup-summary",
        style: "white-space: pre-wrap; margin-top: 0.6em;",
      },
      [""],
    );
    const textArea = E(
      "textarea",
      {
        class: "cbi-input-textarea",
        style:
          "width: 100%; min-height: 220px; font-family: monospace; margin-top: 0.6em;",
        rows: 12,
        placeholder: _(
          "# Paste Prohod, Podkop 0.7 or Forkop UCI settings here",
        ),
      },
      [""],
    );
    const sourceSelect = E(
      "select",
      { class: "cbi-input-select", style: "margin-left: 0.5em;" },
      IMPORT_SOURCES.map((item) =>
        E("option", { value: item.value }, [_(item.label)]),
      ),
    );
    const fileInput = E("input", {
      type: "file",
      accept: ".uci,.txt,.conf,text/plain",
      style: "margin-left: 0.5em;",
    });
    fileInput.addEventListener("change", () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file || typeof file.text !== "function") return;
      file.text().then((text) => {
        textArea.value = text;
        summary.replaceChildren([
          _("File loaded into the editor: ") +
            file.name +
            " — " +
            _("run Check preview next."),
        ]);
      });
    });

    const showBusy = (text) => {
      status.replaceChildren([text]);
      summary.replaceChildren([""]);
    };
    const showReply = (reply) => {
      summary.replaceChildren([formatImportSummary(reply)]);
    };

    const textDescriptor = () => ({
      kind: "text",
      source: sourceSelect.value || "auto",
      content: textArea.value,
    });

    const doPreviewText = async () => {
      showBusy(_("Checking settings (preview only, nothing written)…"));
      try {
        const reply = await controller.preview(textDescriptor());
        showReply(reply);
      } catch (e) {
        summary.replaceChildren([String((e && e.message) || e)]);
      }
    };

    const doApplyText = async () => {
      const descriptor = textDescriptor();
      if (!controller.canApply(descriptor)) {
        summary.replaceChildren([
          _(
            "Run Check preview on this exact text and format first. Nothing was changed.",
          ),
        ]);
        return;
      }
      if (
        typeof ui !== "undefined" &&
        ui.showModal &&
        !window.__prohodSkipModalConfirm
      ) {
        ui.showModal(
          _("Confirm import and apply"),
          E("div", {}, [
            E("p", {}, [
              _(
                "Current Prohod settings will be replaced. A backup is saved on the router; if the backend refuses or fails to apply the new settings, the previous settings are restored automatically.",
              ),
            ]),
            E("div", { class: "right" }, [
              E(
                "button",
                {
                  class: "cbi-button",
                  type: "button",
                  click: () => ui.hideModal(),
                },
                [_("Cancel")],
              ),
              " ",
              E(
                "button",
                {
                  class: "cbi-button cbi-button-action",
                  type: "button",
                  click: async () => {
                    ui.hideModal();
                    await runApply(descriptor);
                  },
                },
                [_("Import and apply")],
              ),
            ]),
          ]),
        );
        return;
      }
      await runApply(descriptor);
    };

    const runApply = async (descriptor) => {
      showBusy(_("Backing up, importing and applying settings…"));
      try {
        const reply = await controller.apply(descriptor);
        showReply(reply);
        if (reply && reply.ok && reply.applied) {
          status.replaceChildren([
            _(
              "Applied. Reload the page to see imported settings in the forms (browser cache reload recommended).",
            ),
            E("br"),
            E(
              "button",
              {
                class: "cbi-button",
                type: "button",
                click: () => window.location.reload(),
              },
              [_("Reload page")],
            ),
          ]);
        }
      } catch (e) {
        summary.replaceChildren([String((e && e.message) || e)]);
      }
    };

    const doExport = async () => {
      showBusy(_("Reading current settings…"));
      try {
        const text = await controller.exportNow();
        exportPreview.value = text;
        const name = exportFileName(new Date());
        status.replaceChildren([
          _(
            "Exported settings contain keys, passwords and subscription tokens. Store the file safely: ",
          ) + name,
        ]);
        if (
          typeof Blob !== "undefined" &&
          typeof URL !== "undefined" &&
          URL.createObjectURL &&
          typeof document !== "undefined" &&
          document.body &&
          typeof document.body.appendChild === "function"
        ) {
          const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const link = E("a", { href: url, download: name });
          link.style.display = "none";
          document.body.appendChild(link);
          link.click();
          setTimeout(() => {
            try {
              document.body.removeChild(link);
            } catch (e) {}
            URL.revokeObjectURL(url);
          }, 1000);
        }
      } catch (e) {
        summary.replaceChildren([String((e && e.message) || e)]);
      }
    };

    const exportPreview = E(
      "textarea",
      {
        readonly: "readonly",
        class: "cbi-input-textarea",
        style:
          "width: 100%; min-height: 90px; font-family: monospace; margin-top: 0.5em;",
        rows: 5,
        placeholder: _(
          "# Last exported settings appear here as well as in a downloaded file",
        ),
      },
      [""],
    );

    const doOldPodkopPreview = async () => {
      showBusy(_("Reading /etc/config/podkop on the router (preview only)…"));
      const descriptor = {
        kind: "file",
        path: "/etc/config/podkop",
        source: "podkop",
      };
      try {
        const reply = await controller.preview(descriptor);
        showReply(reply);
        if (reply && reply.ok && window.confirm) {
          if (
            window.confirm(
              _(
                "Import these converted settings from /etc/config/podkop into Prohod now? The original file stays untouched and the current Prohod settings are backed up.",
              ),
            )
          ) {
            await runApply(descriptor);
          }
        }
      } catch (e) {
        summary.replaceChildren([String((e && e.message) || e)]);
      }
    };

    cachedNode = E("div", { class: "prohod-backup-panel" }, [
      E("h3", {}, [_("Export current Prohod settings")]),
      E("p", {}, [
        _(
          "Downloads the exact committed /etc/config/svoboda file. It contains all keys and secrets — do not share it publicly.",
        ),
      ]),
      E(
        "button",
        {
          class: "cbi-button cbi-button-action",
          type: "button",
          click: doExport,
        },
        [_("Export and download settings")],
      ),
      exportPreview,

      E("hr", { style: "margin: 1.5em 0;" }),
      E("h3", {}, [_("Import settings from another configuration")]),
      E("p", {}, [
        _(
          "Supported: Prohod/podkop-experimental format 2, Podkop 0.7, and Forkop 2.0 (common sections). Forkop conversion notes list what was simplified or skipped. Import always makes a backup; a failed apply rolls back automatically.",
        ),
      ]),
      E("div", { style: "margin-bottom: 0.5em;" }, [
        E("label", { style: "font-weight: bold;" }, [_("Source format: ")]),
        sourceSelect,
        fileInput,
      ]),
      textArea,
      E(
        "div",
        {
          style:
            "margin-top: 0.6em; display: flex; gap: 0.6em; flex-wrap: wrap;",
        },
        [
          E(
            "button",
            {
              class: "cbi-button cbi-button-neutral",
              type: "button",
              click: doPreviewText,
            },
            [_("Check preview")],
          ),
          E(
            "button",
            {
              class: "cbi-button cbi-button-save",
              type: "button",
              click: doApplyText,
            },
            [_("Import and apply")],
          ),
          E(
            "button",
            { class: "cbi-button", type: "button", click: doOldPodkopPreview },
            [_("Migrate from /etc/config/podkop on router")],
          ),
        ],
      ),
      status,
      summary,
    ]);
    return cachedNode;
  }

  const o = section.option(form.DummyValue, "_prohod_backup_mount");
  o.rawhtml = true;
  o.cfgvalue = renderUI;
  return section;
}

const EntryPoint = {
  createBackupContent,
  normalizeExecReply,
  parseImportReply,
  descriptorKey,
  makeBackupController,
  formatImportSummary,
  exportFileName,
};

return baseclass.extend(EntryPoint);
