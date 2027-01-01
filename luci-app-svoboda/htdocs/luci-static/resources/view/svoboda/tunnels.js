"use strict";
"require form";
"require baseclass";
"require uci";
"require ui";
"require view.svoboda.main as main";

// The Tunnels tab: WireGuard and AmneziaWG tunnel sources ("config source" sections with
// option type 'tunnel'), pasted as their .conf profile and referenced by the rules as sources.

const TUNNEL_TYPE = "tunnel";

function sourceOf(name) {
  const found = name ? uci.get("svoboda", name) : null;
  return found && found[".type"] === "source" ? found : null;
}

function tunnelSourceFilter(section_id) {
  const item = sourceOf(section_id);
  return !!item && item.type === TUNNEL_TYPE;
}

// For the Servers tab filter in source.js (coordinator mounts it there): a source section or
// type string belongs to the main Servers list only when it is not a tunnel.
function sourceTypeFilter(sourceOrType) {
  const type =
    typeof sourceOrType === "string"
      ? sourceOrType
      : sourceOrType && sourceOrType.type;
  return type !== TUNNEL_TYPE;
}

function parseConf(value) {
  return main.parseWireGuardConfText(String(value == null ? "" : value));
}

function detourCycle(section_id, value) {
  const graph = {};
  uci.sections("svoboda", "source").forEach((item) => {
    const name = item[".name"];
    const detour = String(
      (name === section_id ? value : item.tunnel_detour) || "",
    ).trim();
    if (item.type === TUNNEL_TYPE && detour) {
      graph[name] = detour;
    }
  });
  const chain = [section_id];
  const seen = { [section_id]: 0 };
  let next = String(value || "").trim();
  while (next && next !== "direct") {
    if (Object.prototype.hasOwnProperty.call(seen, next)) {
      return chain.slice(seen[next]).concat(next).join(" -> ");
    }
    seen[next] = chain.length;
    chain.push(next);
    if (!graph[next]) {
      break;
    }
    next = graph[next];
  }
  return "";
}

function validateDetour(section_id, value) {
  value = String(value || "").trim();
  if (!value || value === "direct") {
    return true;
  }
  if (value === section_id) {
    return _("A tunnel cannot connect through itself");
  }
  if (!sourceOf(value)) {
    return _("The source %s is deleted: choose another one").format(value);
  }
  const cycle = detourCycle(section_id, value);
  if (cycle) {
    return _("Tunnel detour cycle: %s").format(cycle);
  }
  return true;
}

// What prohod.js gridSection calls from its hooks.added: sets the type of the new source.
function tunnelAdded(name) {
  uci.set("svoboda", name, "type", TUNNEL_TYPE);
}

function tunnelRemoved(name) {
  const detourThrough = uci
    .sections("svoboda", "source")
    .filter(
      (item) =>
        item.type === TUNNEL_TYPE &&
        item[".name"] !== name &&
        String(item.tunnel_detour || "").trim() === name,
    )
    .map((item) => item.label || item[".name"]);
  if (detourThrough.length) {
    ui.addNotification(
      null,
      E("p", {}, [
        _(
          "These tunnels connect through the deleted tunnel (tunnel_detour): %s. Change their detour",
        ).format(detourThrough.join(", ")),
      ]),
      "warning",
    );
  }
  const used = uci
    .sections("svoboda", "member")
    .filter((row) => row.source === name || row.via === name)
    .map((row) => {
      const rule = uci.get("svoboda", row.section);
      return (rule && (rule.label || row.section)) || row.section;
    })
    .filter((rule, index, all) => rule && all.indexOf(rule) === index);
  if (used.length) {
    ui.addNotification(
      null,
      E("p", {}, [
        _(
          "The deleted tunnel was used by the rules: %s. Their rows show it as deleted: choose another source there",
        ).format(used.join(", ")),
      ]),
      "warning",
    );
  }
}

function createTunnelsContent(section) {
  section.filter = tunnelSourceFilter;
  section.modaltitle = function (section_id) {
    const item = sourceOf(section_id);
    const name = item ? main.sourceLabel(item) : section_id;
    return _("Tunnels") + " » " + "%h".format("%h".format(name));
  };
  section.renderSectionPlaceholder = function () {
    return E("em", {}, [
      _(
        "Nothing yet: press Add and paste a WireGuard or AmneziaWG .conf profile",
      ),
    ]);
  };

  // Plain LuCI Add fallback when coordinator does not wrap handleAdd via prohod.js gridSection
  // (gridSection calls hooks.added(name) -> tunnelAdded, which also sets type='tunnel').
  const baseHandleAdd = section.handleAdd;
  if (typeof baseHandleAdd === "function") {
    section.handleAdd = function () {
      const before = uci
        .sections("svoboda", "source")
        .map((item) => item[".name"]);
      return Promise.resolve(baseHandleAdd.apply(this, arguments)).then(
        (result) => {
          uci.sections("svoboda", "source").forEach((item) => {
            if (!before.includes(item[".name"]) && item.type !== TUNNEL_TYPE) {
              tunnelAdded(item[".name"]);
            }
          });
          return result;
        },
      );
    };
  }

  let o = section.option(form.HiddenValue, "type");
  o.modalonly = true;
  o.default = TUNNEL_TYPE;
  o.rmempty = false;
  o.load = function () {
    return TUNNEL_TYPE;
  };

  o = section.option(form.DummyValue, "_name", _("Name"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const item = sourceOf(section_id);
    return item ? main.sourceLabel(item) : section_id;
  };

  o = section.option(form.DummyValue, "_summary", _("Profile"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const item = sourceOf(section_id);
    if (!item || !String(item.tunnel_conf || "").trim()) {
      return _("not filled");
    }
    const found = parseConf(item.tunnel_conf);
    if (!found.ok) {
      return _("invalid profile");
    }
    const kind = found.summary.hasAmnezia ? "AmneziaWG" : "WireGuard";
    return kind + " · " + _("%d peers").format(found.summary.peerCount);
  };

  o = section.option(
    form.TextValue,
    "tunnel_conf",
    _("Tunnel .conf profile"),
    _(
      "Paste the WireGuard or AmneziaWG .conf file ([Interface] and [Peer]). DNS lines are ignored (prohod manages DNS itself); PreUp/PostUp/PreDown/PostDown script hooks are refused",
    ),
  );
  o.modalonly = true;
  o.rows = 16;
  o.wrap = "off";
  o.rmempty = false;
  o.placeholder =
    "[Interface]\nPrivateKey = …\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = …\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0";
  o.validate = function (section_id, value) {
    if (!value) {
      return true;
    }
    const found = parseConf(value);
    return found.ok ? true : _(found.error);
  };

  o = section.option(
    form.ListValue,
    "tunnel_detour",
    _("Connect through"),
    _(
      "The tunnel's own sockets connect through another source. Empty: directly",
    ),
  );
  o.modalonly = true;
  o.rmempty = true;
  o.default = "";
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    this.value("", _("Directly (no detour)"));
    uci.sections("svoboda", "source").forEach((item) => {
      if (item[".name"] === section_id) {
        return;
      }
      this.value(
        item[".name"],
        main.sourceLabel(item) +
          (main.sourceFilled(item) ? "" : " (" + _("not filled") + ")"),
      );
    });
    const saved =
      cfgvalue != null
        ? String(cfgvalue)
        : String(uci.get("svoboda", section_id, "tunnel_detour") || "");
    if (saved && !this.keylist.includes(saved)) {
      this.value(saved, _("%s (deleted)").format(saved));
    }
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.validate = validateDetour;

  o = section.option(
    form.Value,
    "label",
    _("Name"),
    _("Shown in the rules and the dashboard"),
  );
  o.modalonly = true;
  o.validate = function (section_id, value) {
    return String(value || "").length > 64 ? _("At most 64 characters") : true;
  };
}

const EntryPoint = {
  createTunnelsContent,
  tunnelAdded,
  tunnelRemoved,
  tunnelSourceFilter,
  sourceTypeFilter,
  TUNNEL_TYPE,
};

return baseclass.extend(EntryPoint);
