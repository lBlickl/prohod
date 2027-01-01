"use strict";
"require form";
"require baseclass";
"require uci";
"require ui";

// In-router VPN servers ("config server") and their client accounts
// ("config server_client"). The sections are separate from routing "config section".
// Every modal field is a taboption of a tab; columns are modalonly=false.

var PROTOCOLS = [
  "vless",
  "trojan",
  "shadowsocks",
  "hysteria2",
  "tuic",
  "vmess",
  "anytls",
  "mixed",
  "http",
  "socks",
  "trusttunnel",
  "mieru",
];

var RESERVED_PORTS = [53, 9090, 1602, 1603, 1604, 1605, 1606, 1607, 1608];

function reservedMixedPorts() {
  var ports = [];
  uci.sections("svoboda", "section").forEach(function (row) {
    var port = Number(row.mixed_proxy_port || 0);
    if (port >= 1 && port <= 65535 && ports.indexOf(port) < 0) ports.push(port);
  });
  return ports;
}

function validatePort(value) {
  var text = String(value == null ? "" : value).trim();
  if (!/^\d+$/.test(text))
    return _("Port must be a whole number from 1 to 65535");
  var port = Number(text);
  if (port < 1 || port > 65535) return _("Port must be from 1 to 65535");
  if (
    RESERVED_PORTS.indexOf(port) >= 0 ||
    reservedMixedPorts().indexOf(port) >= 0
  ) {
    return _(
      "Port %s is reserved by Prohod (DNS, Clash API, transparent proxy or a mixed proxy)",
    ).format(String(port));
  }
  return true;
}

function validatePortOrEmpty(value) {
  if (value == null || String(value).trim() === "") return true;
  return validatePort(value);
}

function validateUsername(value) {
  return /^[A-Za-z0-9_.@-]{1,64}$/.test(String(value == null ? "" : value))
    ? true
    : _(
        "Login: 1-64 characters from A-Z, a-z, 0-9, dot, underscore, @ or hyphen",
      );
}

function validateIfname(value) {
  return /^[A-Za-z0-9_.:@-]{1,15}$/.test(String(value == null ? "" : value))
    ? true
    : _("Interface name: 1-15 characters from A-Z, a-z, 0-9, _ . : @ -");
}

function validIPv4(text) {
  var parts = text.split(".");
  if (parts.length !== 4) return false;
  for (var i = 0; i < parts.length; i++) {
    if (!/^(0|[1-9]\d{0,2})$/.test(parts[i]) || Number(parts[i]) > 255)
      return false;
  }
  return true;
}

function validHostname(text) {
  if (!text || text.length > 253) return false;
  if (text.charAt(text.length - 1) === ".") text = text.slice(0, -1);
  var labels = text.split(".");
  for (var i = 0; i < labels.length; i++) {
    if (!/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(labels[i]))
      return false;
  }
  return labels.length > 0;
}

function validatePublicAddress(value) {
  var text = String(value == null ? "" : value).trim();
  if (!text) return true;
  if (text.charAt(0) === "[" && text.charAt(text.length - 1) === "]")
    text = text.slice(1, -1);
  if (text === "0.0.0.0" || text === "::") {
    return _(
      "0.0.0.0 and :: are wildcard addresses, not the public address of the server",
    );
  }
  if (/^\d+(\.\d+)*$/.test(text))
    return validIPv4(text)
      ? true
      : _("Enter a valid IPv4 address (each octet 0-255)");
  if (validIPv4(text) || validHostname(text)) return true;
  if (/^[0-9A-Fa-f:]{2,45}$/.test(text) && (text.match(/:/g) || []).length >= 2)
    return true;
  return _(
    "Enter a domain name or an IPv4/IPv6 address without scheme, port or path",
  );
}

function validateListen(value) {
  var text = String(value == null ? "" : value).trim();
  if (text === "0.0.0.0" || text === "::" || validIPv4(text)) return true;
  if (/^[0-9A-Fa-f:]{2,45}$/.test(text) && (text.match(/:/g) || []).length >= 2)
    return true;
  return _("Listen address must be an IP address, for example 0.0.0.0 or ::");
}

function currentValue(map, section_id, option) {
  var found =
    map && map.root && map.lookupOption
      ? map.lookupOption(option, section_id)
      : null;
  if (found && found[0]) {
    var value = found[0].formvalue(section_id);
    if (value != null) return value;
  }
  return uci.get("svoboda", section_id, option);
}

function plainSecret(node) {
  var input = node && node.querySelector ? node.querySelector("input") : null;
  if (input && input.setAttribute) {
    input.setAttribute("autocomplete", "off");
    input.setAttribute("autocapitalize", "off");
    input.setAttribute("spellcheck", "false");
    input.setAttribute("data-lpignore", "true");
    input.setAttribute("data-1p-ignore", "true");
  }
  return node;
}

function secretWidget(originalRender) {
  return function (section_id, option_index, cfgvalue) {
    var node = originalRender
      ? originalRender.call(this, section_id, option_index, cfgvalue)
      : form.Value.prototype.renderWidget.call(
          this,
          section_id,
          option_index,
          cfgvalue,
        );
    return plainSecret(node);
  };
}

function serverLabel(section_id) {
  var row = uci.get("svoboda", section_id) || {};
  return String(row.label || "").trim() || section_id;
}

function ruleLabel(section_id) {
  var row = uci.get("svoboda", section_id) || {};
  return String(row.label || "").trim() || section_id;
}

function clientName(section_id) {
  var row = uci.get("svoboda", section_id) || {};
  return String(row.name || "").trim() || section_id;
}

function ruleChoices(o) {
  o.value("", _("None (or server default)"));
  uci.sections("svoboda", "section").forEach(function (rule) {
    o.value(rule[".name"], ruleLabel(rule[".name"]));
  });
}

function assertNoAstrayFields(section, who) {
  var astray = section.children.filter(function (field) {
    return field.modalonly !== false && !field.tab;
  });
  if (astray.length) {
    throw new Error(
      who +
        ": no tab for " +
        astray
          .map(function (field) {
            return field.option;
          })
          .join(", ") +
        ": the next save would delete its value",
    );
  }
}

// --- Link fetching, formatting and modal (all DOM nodes built with E() text children) ---

var linksRpc = null;

function callServerLinks(serverName, addressOverride) {
  if (typeof rpc === "undefined" || !rpc || typeof rpc.declare !== "function") {
    return Promise.resolve({
      code: -1,
      stdout: "",
      stderr: _("ubus rpc is not available"),
    });
  }
  if (!linksRpc) {
    linksRpc = rpc.declare({
      object: "prohod",
      method: "run",
      params: ["command", "params"],
      nobatch: true,
    });
  }
  var params = [];
  if (serverName) {
    params.push(serverName);
    if (addressOverride) params.push(addressOverride);
  } else if (addressOverride) {
    params.push("", addressOverride);
  }
  return Promise.resolve(linksRpc("server_links", params)).then(
    function (reply) {
      return reply;
    },
    function (err) {
      return {
        code: -1,
        stdout: "",
        stderr: String((err && err.message) || err),
      };
    },
  );
}

function parseLinksReply(reply) {
  if (!reply)
    return {
      links: [],
      error: _("No answer from prohod: is the service running?"),
    };
  if (
    typeof reply === "object" &&
    typeof reply.code === "number" &&
    reply.code !== 0
  ) {
    return {
      links: [],
      error:
        String(reply.stderr || "").trim() || _("prohod server_links failed"),
    };
  }
  var text = typeof reply === "string" ? reply : String(reply.stdout || "");
  if (!text.trim())
    return { links: [], error: _("Empty answer from prohod server_links") };
  try {
    var data = JSON.parse(text);
    if (!Array.isArray(data))
      return {
        links: [],
        error: _("prohod server_links did not return a list"),
      };
    return { links: data, error: "" };
  } catch (e) {
    return {
      links: [],
      error: _("Could not read links JSON returned by prohod"),
    };
  }
}

function formatLinksText(links) {
  var lines = [];
  links.forEach(function (item) {
    if (item.url) lines.push(item.url);
    else if (item.error)
      lines.push("# " + (item.label || item.client_name) + ": " + item.error);
  });
  return lines.length ? lines.join("\n") + "\n" : "";
}

function copyLinksText(text) {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    navigator.clipboard.writeText
  ) {
    return navigator.clipboard.writeText(text).then(
      function () {
        return true;
      },
      function () {
        return false;
      },
    );
  }
  try {
    var area = E("textarea", {});
    area.value = text;
    if (document.body) {
      document.body.appendChild(area);
      var ok = document.execCommand("copy");
      area.remove();
      return Promise.resolve(ok);
    }
  } catch (e) {}
  return Promise.resolve(false);
}

function downloadLinksText(text, fileName) {
  try {
    var blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = E("a", { href: url, download: fileName });
    if (document.body) document.body.appendChild(a);
    a.click();
    if (a.remove) a.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1000);
  } catch (e) {
    if (ui && typeof ui.addNotification === "function") {
      ui.addNotification(
        null,
        E("p", {}, [_("Download failed: ") + String(e)]),
      );
    }
  }
}

// openLinksModal opens the links viewer of one server (optionally filtered to one client
// name). Returned handles make the modal testable without a real browser DOM.
function openLinksModal(serverName, onlyClientName) {
  var title = _("Client links") + " — " + serverLabel(serverName);
  var status = E(
    "div",
    { class: "prohod-links-status", style: "margin:0.5em 0" },
    [_("Loading links...")],
  );
  var textArea = E("textarea", {
    readonly: "readonly",
    rows: "14",
    style: "width:100%;font-family:monospace",
    click: function (ev) {
      var node = (ev && ev.target) || textArea;
      if (node && typeof node.select === "function") node.select();
    },
  });
  var listBox = E("div", { class: "prohod-links-list" }, []);
  var savedAddress = String(
    uci.get("svoboda", serverName, "public_address") || "",
  );
  var addressInput = E("input", {
    type: "text",
    class: "cbi-input-text",
    value: savedAddress,
    placeholder: _("External domain or IP override (used for links only)"),
    style: "width:100%;margin:0.25em 0 0.5em 0",
  });

  var currentLinks = [];
  var buttons = E(
    "div",
    { style: "display:flex;flex-wrap:wrap;gap:0.4em;margin-bottom:0.5em" },
    [
      E(
        "button",
        {
          type: "button",
          class: "cbi-button cbi-button-action",
          click: function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            load();
          },
        },
        [_("Reload links")],
      ),
      E(
        "button",
        {
          type: "button",
          class: "cbi-button",
          click: function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            copyLinksText(textArea.value || formatLinksText(currentLinks)).then(
              function (ok) {
                status.textContent = ok
                  ? _("Copied links to clipboard")
                  : _(
                      "Copy refused by browser; select the text and copy it by hand",
                    );
              },
            );
          },
        },
        [_("Copy all links")],
      ),
      E(
        "button",
        {
          type: "button",
          class: "cbi-button",
          click: function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            downloadLinksText(
              formatLinksText(currentLinks),
              fileNameFor(serverName),
            );
          },
        },
        [_("Download .txt")],
      ),
      E(
        "button",
        {
          type: "button",
          class: "cbi-button",
          click: function (ev) {
            if (ev && ev.preventDefault) ev.preventDefault();
            if (ui && typeof ui.hideModal === "function") ui.hideModal();
          },
        },
        [_("Close")],
      ),
    ],
  );

  function fileNameFor(name) {
    var safe = String(name || "")
      .replace(/[^A-Za-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "");
    return safe ? "prohod-server-" + safe + ".txt" : "prohod-server-links.txt";
  }

  function load() {
    var overrideAddress = String(
      addressInput.value || addressInput.getAttribute("value") || "",
    ).trim();
    status.textContent = _("Loading links...");
    return callServerLinks(serverName, overrideAddress).then(function (reply) {
      var parsed = parseLinksReply(reply);
      if (parsed.error) {
        currentLinks = [];
        textArea.value = "";
        listBox.replaceChildren();
        status.textContent =
          parsed.error +
          " " +
          _(
            "Tip: Save & Apply first so keys and passwords are generated and written.",
          );
        return currentLinks;
      }
      currentLinks = parsed.links.filter(function (item) {
        if (!onlyClientName) return true;
        return (
          item.client_name === onlyClientName ||
          (!item.client_name && onlyClientName === "")
        );
      });
      var text = formatLinksText(currentLinks);
      textArea.value = text;
      var summary = E("div", {}, [currentLinks.length + " " + _("link(s)")]);
      var nodes = [summary];
      currentLinks.forEach(function (item) {
        var children = [
          E("strong", {}, [
            String(item.label || item.server_label || item.client_name),
          ]),
          E("div", { style: "word-break:break-all;font-family:monospace" }, [
            String(item.url || item.error || ""),
          ]),
        ];
        if (item.disabled) {
          children.push(
            E("em", { style: "color:#b45309" }, [
              _(
                " (disabled — not active in running configuration until enabled and applied)",
              ),
            ]),
          );
        }
        if (item.error && item.url) {
          children.push(
            E("div", { style: "color:#b91c1c" }, [String(item.error)]),
          );
        }
        nodes.push(
          E(
            "div",
            {
              class: "prohod-link-item",
              style:
                "margin:0.5em 0;padding:0.4em;border:1px solid #ddd;border-radius:4px",
            },
            children,
          ),
        );
      });
      if (!currentLinks.length) {
        nodes.push(E("em", {}, [_("No clients to show for this server.")]));
      }
      listBox.replaceChildren.apply(listBox, nodes);
      status.textContent = text
        ? _(
            "Select and copy links, or use Copy / Download. Secrets: do not share publicly.",
          )
        : "";
      return currentLinks;
    });
  }

  ui.showModal(title, [
    E("p", {}, [
      _(
        "Links come from saved settings. Empty keys or missing public address: fill public_address or override above, Save & Apply, then press Reload links.",
      ),
    ]),
    addressInput,
    buttons,
    status,
    textArea,
    listBox,
  ]);
  return {
    load: load,
    textArea: textArea,
    listBox: listBox,
    status: status,
    getLinks: function () {
      return currentLinks;
    },
  };
}

// --- Server grid ---

function createServersContent(section) {
  section.addremove = true;
  section.modaltitle = function (section_id) {
    return (
      _("VPN Server") +
      " » " +
      "%h".format("%h".format(serverLabel(section_id)))
    );
  };
  section.filter = function (section_id) {
    var row = uci.get("svoboda", section_id);
    return !!row && row[".type"] === "server";
  };
  section.renderSectionPlaceholder = function () {
    return E("em", {}, [
      _(
        "No VPN server yet: press Add. A new server is off until you turn it on and apply.",
      ),
    ]);
  };

  section.tab("basic", _("General"));
  section.tab("security", _("Security & TLS"));
  section.tab("proto", _("Protocol"));
  section.tab("routing", _("Routing & Links"));

  // Grid columns (not modal fields)
  var o = section.option(form.Flag, "enabled", _("On"));
  o.modalonly = false;
  o.editable = true;
  o.default = "0";
  o.rmempty = false;
  o.width = "6%";

  o = section.option(form.DummyValue, "_label", _("Server"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    return E("div", {}, [
      E("strong", {}, [serverLabel(section_id)]),
      E("div", { class: "muted" }, [
        String(uci.get("svoboda", section_id, "protocol") || "vless") +
          " · :" +
          String(uci.get("svoboda", section_id, "listen_port") || "?"),
      ]),
    ]);
  };

  o = section.option(form.DummyValue, "_fw", _("Firewall"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    var row = uci.get("svoboda", section_id) || {};
    var open =
      row.open_firewall !== "0" &&
      row.open_firewall !== "off" &&
      row.open_firewall !== false;
    return open ? _("Open port") : _("Custom firewall");
  };

  o = section.option(form.DummyValue, "_links", _("Links"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    return E(
      "button",
      {
        type: "button",
        class: "cbi-button cbi-button-small",
        click: function (ev) {
          if (ev && ev.preventDefault) ev.preventDefault();
          openLinksModal(section_id);
        },
      },
      [_("Links")],
    );
  };

  // General tab
  o = section.taboption(
    "basic",
    form.Value,
    "label",
    _("Label"),
    _(
      "Shown in the page and in share link names; the inbound tag always uses the UCI section name",
    ),
  );
  o.modalonly = true;
  o.validate = function (section_id, value) {
    return String(value || "").length > 128
      ? _("At most 128 characters")
      : true;
  };

  o = section.taboption(
    "basic",
    form.Flag,
    "enabled",
    _("Enabled"),
    _(
      "Default 0: a saved server listens and opens firewall ports only after you enable it and apply",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = false;

  o = section.taboption("basic", form.ListValue, "protocol", _("Protocol"));
  o.modalonly = true;
  o.default = "vless";
  o.rmempty = false;
  PROTOCOLS.forEach(function (p) {
    o.value(p, p);
  });

  o = section.taboption(
    "basic",
    form.Value,
    "listen",
    _("Listen address"),
    _(
      "0.0.0.0 listens on IPv4 (works on IPv4-only kernels); :: for IPv6/dual-stack when the router has IPv6",
    ),
  );
  o.modalonly = true;
  o.default = "0.0.0.0";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    return validateListen(value);
  };

  o = section.taboption(
    "basic",
    form.Value,
    "listen_port",
    _("Listen port"),
    _(
      "1..65535, must not collide with Prohod reserved ports, mixed proxy ports or another enabled server",
    ),
  );
  o.modalonly = true;
  o.default = "443";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    // Disabled drafts may leave the port empty; an enabled server needs one.
    var enabled =
      String(currentValue(section.map, section_id, "enabled")) === "1";
    return !enabled ? validatePortOrEmpty(value) : validatePort(value);
  };

  o = section.taboption(
    "basic",
    form.Value,
    "public_address",
    _("Public address (domain or IP)"),
    _(
      "Address clients outside the router use to reach it (DDNS name or public IP). Required for share links; never 0.0.0.0.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.validate = function (section_id, value) {
    return validatePublicAddress(value);
  };

  o = section.taboption(
    "basic",
    form.Flag,
    "open_firewall",
    _("Open ports in Prohod firewall"),
    _(
      "Writes accept rules to the fw4 input include 31-prohod-servers.nft and reloads fw4 without editing /etc/config/firewall. Turn off only if you open the ports with your own firewall rules.",
    ),
  );
  o.modalonly = true;
  o.default = "1";
  o.rmempty = false;

  o = section.taboption(
    "basic",
    form.DynamicList,
    "listen_interfaces",
    _("Interfaces to open on"),
    _(
      "Network/device names (e.g. wan, br-lan); empty allows the port from every interface when Open ports is on",
    ),
  );
  o.modalonly = true;
  o.retain = true;
  o.placeholder = "wan";
  o.validate = function (section_id, value) {
    var list = Array.isArray(value) ? value : value ? [value] : [];
    for (var i = 0; i < list.length; i++) {
      var res = validateIfname(list[i]);
      if (res !== true) return res;
    }
    return true;
  };

  // Security tab
  o = section.taboption(
    "security",
    form.ListValue,
    "security",
    _("Security"),
    _(
      "vless: none/tls/reality (reality recommended); trojan: none/tls/reality; vmess: none/tls. hysteria2, tuic, anytls, trusttunnel always use TLS (default); mieru/ss/mixed/http/socks do not use TLS.",
    ),
  );
  o.modalonly = true;
  o.rmempty = true;
  o.retain = false;
  o.value("none", _("none (no TLS)"));
  o.value("tls", _("TLS (self-signed certificate by default)"));
  o.value("reality", _("Reality (recommended for VLESS)"));
  o.depends("protocol", "vless");
  o.depends("protocol", "trojan");
  o.depends("protocol", "vmess");

  o = section.taboption(
    "security",
    form.Value,
    "tls_server_name",
    _("TLS server name (SNI / certificate SAN)"),
    _(
      "Default for TLS: public_address domain or prohod.local. For Reality defaults to the handshake server.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value) return true;
    return validateListen(value) === true || validHostname(String(value))
      ? true
      : _("Enter a host name or IP address");
  };
  o.depends("security", "tls");
  ["hysteria2", "tuic", "anytls", "trusttunnel"].forEach(function (p) {
    o.depends("protocol", p);
  });

  o = section.taboption(
    "security",
    form.Value,
    "tls_certificate_path",
    _("Custom certificate path"),
    _(
      "Absolute router path to a PEM certificate (e.g. from acme.sh); leave both paths empty for an auto-generated self-signed certificate",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value) return true;
    return String(value).charAt(0) === "/"
      ? true
      : _("Path must be absolute (start with /)");
  };
  o.depends("security", "tls");
  ["hysteria2", "tuic", "anytls", "trusttunnel"].forEach(function (p) {
    o.depends("protocol", p);
  });

  o = section.taboption(
    "security",
    form.Value,
    "tls_key_path",
    _("Custom private key path"),
    _(
      "Absolute router path to the PEM private key; set both certificate and key paths together",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value) return true;
    return String(value).charAt(0) === "/"
      ? true
      : _("Path must be absolute (start with /)");
  };
  o.depends("security", "tls");
  ["hysteria2", "tuic", "anytls", "trusttunnel"].forEach(function (p) {
    o.depends("protocol", p);
  });

  o = section.taboption(
    "security",
    form.Value,
    "reality_handshake_server",
    _("Reality handshake server"),
    _("Target TLS site Reality borrows its handshake from; SNI matches it"),
  );
  o.modalonly = true;
  o.default = "www.microsoft.com";
  o.rmempty = false;
  o.retain = true;
  o.depends("security", "reality");
  o.validate = function (section_id, value) {
    return validHostname(String(value || "")) || validateListen(value) === true
      ? true
      : _("Enter a host name or IP address");
  };

  o = section.taboption(
    "security",
    form.Value,
    "reality_handshake_port",
    _("Reality handshake port"),
    _("Remote port of the handshake target (default 443)"),
  );
  o.modalonly = true;
  o.default = "443";
  o.rmempty = false;
  o.retain = true;
  o.depends("security", "reality");
  o.validate = function (section_id, value) {
    var port = Number(value || 443);
    return /^\d+$/.test(String(value)) && port >= 1 && port <= 65535
      ? true
      : _("Port must be from 1 to 65535");
  };

  o = section.taboption(
    "security",
    form.Value,
    "reality_private_key",
    _("Reality private key"),
    _(
      "Auto-generated on Save & Apply when empty; an existing key is never rotated. Clearing it and applying creates a new key pair.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.password = true;
  o.retain = true;
  o.renderWidget = secretWidget();
  o.depends("security", "reality");

  o = section.taboption(
    "security",
    form.Value,
    "reality_public_key",
    _("Reality public key"),
    _(
      "Derived automatically from the private key by the backend; links take pbk from it",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.readonly = true;
  o.retain = true;
  o.depends("security", "reality");

  o = section.taboption(
    "security",
    form.Value,
    "reality_short_id",
    _("Reality short_id"),
    _("Hexadecimal, even length up to 16 digits; auto-generated when empty"),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = true;
  o.depends("security", "reality");
  o.validate = function (section_id, value) {
    if (!value) return true;
    return /^([0-9a-fA-F]{2}){1,8}$/.test(String(value))
      ? true
      : _("2 to 16 hexadecimal digits (even count)");
  };

  o = section.taboption(
    "security",
    form.ListValue,
    "flow",
    _("VLESS flow"),
    _(
      "xtls-rprx-vision requires TLS, Reality or VLESS Encryption (without encryption and TLS it is refused)",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = false;
  o.value("xtls-rprx-vision", "xtls-rprx-vision");
  o.depends("protocol", "vless");

  o = section.taboption(
    "security",
    form.ListValue,
    "vless_encryption",
    _("VLESS Encryption (Xray mlkem768x25519plus)"),
    _(
      "Keys are generated on Save & Apply; links carry the matching client encryption setting automatically. Works with flow without TLS or over TLS/Reality.",
    ),
  );
  o.modalonly = true;
  o.default = "none";
  o.rmempty = false;
  o.retain = false;
  o.value("none", _("none"));
  o.value("native", "native");
  o.value("xorpub", "xorpub");
  o.value("random", "random");
  o.depends("protocol", "vless");

  // Protocol tab
  o = section.taboption(
    "proto",
    form.ListValue,
    "method",
    _("Shadowsocks method"),
    _(
      "AEAD methods whose multi-user keys are per-client passwords; 2022 fixed-length PSK methods are not offered",
    ),
  );
  o.modalonly = true;
  o.default = "aes-128-gcm";
  o.rmempty = false;
  ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"].forEach(
    function (m) {
      o.value(m, m);
    },
  );
  o.depends("protocol", "shadowsocks");

  o = section.taboption(
    "proto",
    form.ListValue,
    "network",
    _("TrustTunnel transport"),
    _("HTTP/2 over TCP, HTTP/3 over QUIC (UDP), or both listeners"),
  );
  o.modalonly = true;
  o.default = "tcp";
  o.rmempty = false;
  o.value("tcp", _("TCP (HTTP/2)"));
  o.value("udp", _("UDP (HTTP/3 QUIC)"));
  o.value("tcp_udp", _("Both TCP and UDP (TCP + QUIC listeners)"));
  o.depends("protocol", "trusttunnel");

  o = section.taboption(
    "proto",
    form.ListValue,
    "transport",
    _("Mieru transport"),
    _(
      "Mieru listeners use TCP by default or UDP; mieru uses native encryption, not TLS",
    ),
  );
  o.modalonly = true;
  o.default = "TCP";
  o.rmempty = false;
  o.value("TCP", "TCP");
  o.value("UDP", "UDP");
  o.depends("protocol", "mieru");

  o = section.taboption(
    "proto",
    form.Value,
    "mtu",
    _("Mieru MTU (optional)"),
    _("576..65535, empty leaves mieru default"),
  );
  o.modalonly = true;
  o.optional = true;
  o.depends("protocol", "mieru");
  o.validate = function (section_id, value) {
    if (!value) return true;
    var n = Number(value);
    return /^\d+$/.test(String(value)) && n >= 576 && n <= 65535
      ? true
      : _("MTU must be from 576 to 65535");
  };

  o = section.taboption(
    "proto",
    form.Flag,
    "allow_anonymous",
    _("Allow anonymous (no login/password)"),
    _(
      "WARNING: on a WAN interface this creates an OPEN PROXY anyone on the internet can use for abuse. Allowed only for mixed, http and socks, and requires all clients of the server to be disabled.",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = false;
  o.retain = false;
  o.depends("protocol", "mixed");
  o.depends("protocol", "http");
  o.depends("protocol", "socks");

  // Routing & links tab
  o = section.taboption(
    "routing",
    form.ListValue,
    "routing_mode",
    _("Routing mode for server clients"),
    _(
      "rules: Prohod domain/list rules apply to matched names, unmatched go to fallback (routing_section) or direct. direct: all client traffic goes direct. section: all client traffic goes to one rule's servers.",
    ),
  );
  o.modalonly = true;
  o.default = "rules";
  o.rmempty = false;
  o.value("rules", _("Prohod rules (with fallback)"));
  o.value("direct", _("Direct (out from the router)"));
  o.value("section", _("One routing section's servers"));

  o = section.taboption(
    "routing",
    form.ListValue,
    "routing_section",
    _("Routing section (target or fallback)"),
    _(
      "Required for section mode; optional fallback target in rules mode. In rules mode a direct or block rule is also allowed as fallback.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.rmempty = true;
  o.retain = true;
  ruleChoices(o);
  o.depends("routing_mode", "rules");
  o.depends("routing_mode", "section");
  o.validate = function (section_id, value) {
    var mode = String(
      currentValue(section.map, section_id, "routing_mode") || "rules",
    );
    if (mode === "section" && !value)
      return _("Choose a routing section for section mode");
    return true;
  };

  o = section.taboption(
    "routing",
    form.DummyValue,
    "_links_action",
    _("Share links and client outbound JSON"),
    _(
      "Generated credentials are written on Save & Apply; links carry the public address.",
    ),
  );
  o.modalonly = true;
  o.textvalue = function (section_id) {
    return E(
      "button",
      {
        type: "button",
        class: "cbi-button cbi-button-action",
        click: function (ev) {
          if (ev && ev.preventDefault) ev.preventDefault();
          openLinksModal(section_id);
        },
      },
      [_("Open links viewer / copy / download")],
    );
  };

  assertNoAstrayFields(section, "servers.js");
}

// --- Client grid ---

function createServerClientsContent(clientSection, serverFilter) {
  clientSection.addremove = true;
  clientSection.modaltitle = function (section_id) {
    return (
      _("VPN Client") + " » " + "%h".format("%h".format(clientName(section_id)))
    );
  };
  clientSection.filter = function (section_id) {
    var row = uci.get("svoboda", section_id);
    if (!row || row[".type"] !== "server_client") return false;
    if (typeof serverFilter === "function")
      return Boolean(serverFilter(row.server, section_id));
    if (serverFilter) return row.server === serverFilter;
    return true;
  };
  clientSection.renderSectionPlaceholder = function () {
    return E("em", {}, [
      _(
        "No VPN client yet: add a client for a server, Save & Apply, and credentials are generated automatically.",
      ),
    ]);
  };

  clientSection.tab("general", _("Client"));
  clientSection.tab("credentials", _("Credentials"));
  clientSection.tab("routing", _("Routing override"));

  var o = clientSection.option(form.Flag, "enabled", _("On"));
  o.modalonly = false;
  o.editable = true;
  o.default = "1";
  o.rmempty = false;

  o = clientSection.option(form.DummyValue, "_client", _("Client"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    var srv = String(uci.get("svoboda", section_id, "server") || "");
    var srvText = srv ? serverLabel(srv) + " (" + srv + ")" : _("no server");
    return E("div", {}, [
      E("strong", {}, [clientName(section_id)]),
      E("div", { class: "muted" }, [srvText]),
    ]);
  };

  o = clientSection.option(form.DummyValue, "_client_links", _("Links"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    var srv = String(uci.get("svoboda", section_id, "server") || "");
    return E(
      "button",
      {
        type: "button",
        class: "cbi-button cbi-button-small",
        disabled: srv ? null : "disabled",
        click: function (ev) {
          if (ev && ev.preventDefault) ev.preventDefault();
          if (srv) openLinksModal(srv, clientName(section_id));
        },
      },
      [_("Links")],
    );
  };

  o = clientSection.taboption(
    "general",
    form.ListValue,
    "server",
    _("Server"),
    _("The VPN server this client belongs to"),
  );
  o.modalonly = true;
  o.rmempty = false;
  uci.sections("svoboda", "server").forEach(function (srv) {
    o.value(
      srv[".name"],
      serverLabel(srv[".name"]) + " (" + srv[".name"] + ")",
    );
  });
  o.validate = function (section_id, value) {
    if (!value) return _("Choose a server");
    var srv = uci.get("svoboda", value);
    return srv && srv[".type"] === "server"
      ? true
      : _("Chosen server does not exist (save servers first)");
  };

  o = clientSection.taboption(
    "general",
    form.Value,
    "name",
    _("Name / login"),
    _(
      "For mixed/http/socks/trusttunnel/mieru this is the exact login: A-Za-z0-9_.@- (1-64). For vless/vmess/uuid and password protocols a display name is fine; the backend derives a safe account name from it. Empty defaults to the section name.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.validate = function (section_id, value) {
    var text = String(value || "");
    if (text && text.length > 64) return _("At most 64 characters");
    var srvName = String(
      currentValue(clientSection.map, section_id, "server") || "",
    );
    var protocol = srvName
      ? String(uci.get("svoboda", srvName, "protocol") || "")
      : "";
    if (
      ["mixed", "http", "socks", "trusttunnel", "mieru"].indexOf(protocol) >= 0
    ) {
      return validateUsername(text);
    }
    return true;
  };

  o = clientSection.taboption(
    "general",
    form.Flag,
    "enabled",
    _("Enabled"),
    _(
      "Only enabled clients of an enabled server are written into the sing-box inbound",
    ),
  );
  o.modalonly = true;
  o.default = "1";
  o.rmempty = false;

  o = clientSection.taboption(
    "credentials",
    form.Value,
    "uuid",
    _("UUID (vless, vmess, tuic)"),
    _(
      "Auto-generated UUIDv4 on Save & Apply when empty. Clear it and apply to issue a new UUID.",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.rmempty = true;
  o.renderWidget = secretWidget();
  o.validate = function (section_id, value) {
    if (!value) return true;
    return /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(
      String(value),
    )
      ? true
      : _("UUID must be in the form xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx");
  };

  o = clientSection.taboption(
    "credentials",
    form.Value,
    "password",
    _("Password"),
    _(
      "Auto-generated strong password on Save & Apply when empty. Clearing a password and applying creates a new one (existing non-empty passwords are never replaced).",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.password = true;
  o.rmempty = true;
  o.renderWidget = secretWidget();
  o.validate = function (section_id, value) {
    var text = String(value || "");
    if (text.length > 255 || /[\x00-\x1f\x7f]/.test(text))
      return _("At most 255 characters and no control characters");
    return true;
  };

  o = clientSection.taboption(
    "credentials",
    form.ListValue,
    "flow",
    _("VLESS flow override"),
    _(
      "Empty inherits the server flow; only valid on vless servers with TLS/Reality or VLESS Encryption",
    ),
  );
  o.modalonly = true;
  o.optional = true;
  o.retain = false;
  o.value("xtls-rprx-vision", "xtls-rprx-vision");
  o.validate = function (section_id, value) {
    if (!value) return true;
    var srvName = String(
      currentValue(clientSection.map, section_id, "server") || "",
    );
    var protocol = srvName
      ? String(uci.get("svoboda", srvName, "protocol") || "")
      : "";
    return protocol === "vless"
      ? true
      : _("Flow override is only valid for clients of a vless server");
  };

  o = clientSection.taboption(
    "routing",
    form.ListValue,
    "routing_mode",
    _("Client routing override"),
    _(
      "Inherit uses the server's routing_mode; direct or section routes only this account's connections (matched by sing-box auth_user).",
    ),
  );
  o.modalonly = true;
  o.default = "";
  o.rmempty = true;
  o.value("", _("Inherit from server"));
  o.value("direct", _("Direct"));
  o.value("section", _("Rule section's servers"));

  o = clientSection.taboption(
    "routing",
    form.ListValue,
    "routing_section",
    _("Override section"),
    _("Rule section whose server selector this client uses in section mode"),
  );
  o.modalonly = true;
  o.optional = true;
  o.rmempty = true;
  o.retain = true;
  ruleChoices(o);
  o.depends("routing_mode", "section");
  o.validate = function (section_id, value) {
    var mode = String(
      currentValue(clientSection.map, section_id, "routing_mode") || "",
    );
    return mode === "section" && !value ? _("Choose a routing section") : true;
  };

  assertNoAstrayFields(clientSection, "servers.js clients");
}

// Hooks for prohod.js gridSection(..., { added: ... }) (also fine without them: model defaults apply).
function serverAdded(name) {
  if (!name) return;
  var defaults = {
    enabled: "0",
    protocol: "vless",
    security: "reality",
    listen: "0.0.0.0",
    listen_port: "443",
    open_firewall: "1",
    vless_encryption: "none",
    routing_mode: "rules",
  };
  Object.keys(defaults).forEach(function (key) {
    if (!uci.get("svoboda", name, key))
      uci.set("svoboda", name, key, defaults[key]);
  });
}

function clientAdded(name, serverName) {
  if (!name) return;
  if (!uci.get("svoboda", name, "enabled"))
    uci.set("svoboda", name, "enabled", "1");
  if (serverName && !uci.get("svoboda", name, "server"))
    uci.set("svoboda", name, "server", serverName);
}

const EntryPoint = {
  createServersContent,
  createServerClientsContent,
  openLinksModal,
  serverAdded,
  clientAdded,
  // Pure helpers exported for Vitest tests and coordinator reuse.
  validatePort,
  validateUsername,
  validatePublicAddress,
  validateIfname,
  validateListen,
  formatLinksText,
  parseLinksReply,
};

return baseclass.extend(EntryPoint);
