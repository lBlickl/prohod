"use strict";
"require form";
"require uci";
"require ui";
"require baseclass";
"require tools.widgets as widgets";
"require network";
"require view.svoboda.main as main";
"require view.svoboda.devices as devices";

// the public lists of masks of the backend (model.DefaultMaskLists)
const MASK_LISTS = [
  "https://raw.githubusercontent.com/Runnin4ik/dpi-detector/main/whitelist_sni.txt",
  "https://cheburcheck.ru/whitelist/domains.csv",
];

// The provider's DNS servers netifd knows now, for the note under the list: those of the
// interfaces with a default route, as the backend takes them.
function providerDNS() {
  return network
    .getWANNetworks()
    .then((networks) => {
      const servers = [];
      networks.forEach((wan) => {
        (wan.getDNSAddrs() || []).forEach((server) => {
          if (!servers.includes(server)) servers.push(server);
        });
      });
      return servers;
    })
    .catch(() => []);
}

// A field of the DNS table keeps its value in a row the page has not drawn yet: LuCI removes
// the value of a field it cannot see when it parses the form (a hidden one, as the address of
// the provider's row, is still removed), and a row Add has just made is not drawn when the
// save that stages it parses the form.
function keepUndrawn(column) {
  column.remove = function (section_id) {
    const root = this.map.root;
    if (root && !root.querySelector('[data-sid="' + section_id + '"]')) {
      return;
    }
    return form.AbstractValue.prototype.remove.apply(this, arguments);
  };
}

// The row of settings without the list of DNS servers (a fresh install, settings of podkop 0.7):
// the one server the backend asks then (model.Load). It is drawn and nothing more: a section of
// the settings is made of it when the user changes it or adds another, so neither a visit nor the
// save of something else has it among the changes.
const PROGRAM_ROW = "prohod_dns_default";

function programServer() {
  return {
    type: uci.get("svoboda", "settings", "dns_type") || "doh",
    server: uci.get("svoboda", "settings", "dns_server") || "1.1.1.1",
  };
}

// The DNS servers in their order, a row each, dragged by the handle to another place, as the
// rows of a rule are.
function dnsServersTable(section) {
  const description = _(
    "Asked for every name that goes directly, one of the lists too, and for the names of a rule with “Resolve real IP for routing”: in the order of the list or the fastest first, as chosen below. Drag a row by its handle to move it.",
  );
  const o = section.taboption(
    "dns",
    form.SectionValue,
    "_dns_servers",
    form.TableSection,
    "dns_server",
    _("DNS servers"),
    description,
  );
  const table = o.subsection;
  table.anonymous = true;
  table.addremove = true;
  table.sortable = true;
  table.nodescriptions = true;
  // what the table was loaded with: the row of the program stays the one on the screen until the
  // next load, though a change of it has made a section by then (the only one there is)
  let ofProgram = false;
  table.cfgsections = function () {
    return ofProgram
      ? [PROGRAM_ROW]
      : form.TableSection.prototype.cfgsections.apply(this, arguments);
  };
  const madeRow = () =>
    uci.sections("svoboda", "dns_server").map((row) => row[".name"])[0];
  const makeRow = () => {
    let row = madeRow();
    if (!row) {
      row = uci.add("svoboda", "dns_server");
      const server = programServer();
      Object.keys(server).forEach((option) => {
        uci.set("svoboda", row, option, server[option]);
      });
    }
    return row;
  };
  // the methods of a column of the table for the row of the program
  const rowOfProgram = (column) => {
    const { load, write, remove } = column;
    column.load = function (section_id) {
      return section_id === PROGRAM_ROW
        ? programServer()[this.option]
        : load.apply(this, arguments);
    };
    column.write = function (section_id, value) {
      return write.call(
        this,
        section_id === PROGRAM_ROW ? makeRow() : section_id,
        value,
      );
    };
    // (the address goes when the type is changed to the provider's DNS)
    column.remove = function (section_id) {
      return section_id === PROGRAM_ROW
        ? madeRow() && uci.unset("svoboda", madeRow(), this.option)
        : remove.apply(this, arguments);
    };
  };
  table.load = function () {
    ofProgram = !madeRow();
    return Promise.all([
      form.TableSection.prototype.load.apply(this, arguments),
      providerDNS().then((servers) => {
        table.description =
          description +
          " " +
          (servers.length
            ? _("The provider's DNS now: %s.").format(servers.join(", "))
            : _("The router knows no DNS server of the provider now."));
      }),
    ]);
  };
  // the order is the order the servers are asked in: dragging only
  table.handleSort = function () {};
  // A new row is a server at once. LuCI stages the section of a new row before its fields
  // are filled in; left so and applied later from the pending changes (another page's Save &
  // Apply), an empty row was a list the backend refused. The save that stages it parses the
  // form, where the row is not drawn yet: its fields keep what Add gave them (keepUndrawn).
  table.handleAdd = function (ev, name) {
    const config = this.uciconfig || this.map.config;
    if (ofProgram) makeRow();
    const row = this.map.data.add(config, this.sectiontype, name);
    this.map.data.set(config, row, "type", "doh");
    this.map.data.set(
      config,
      row,
      "server",
      Object.keys(main.DNS_SERVER_OPTIONS)[0] || "1.1.1.1",
    );
    return this.map.save(null, true);
  };
  // one server is left at least: without the list the server of the options would come back. (The
  // bundle of an older version the browser may still hold has no guard.)
  const guardRemoval = main.guardRemoval || ((remove) => remove);
  table.handleRemove = guardRemoval(function () {
    if (this.cfgsections().length > 1) {
      return form.TableSection.prototype.handleRemove.apply(this, arguments);
    }
    ui.addTimeLimitedNotification(
      null,
      E("p", {}, [
        _(
          "One DNS server is needed at least: change this one, or add another first.",
        ),
      ]),
      5000,
      "warning",
    );
    return Promise.resolve();
  });
  table.renderSectionPlaceholder = function () {
    return E("em", {}, [_("No DNS server: add one.")]);
  };

  let column = table.option(form.ListValue, "type", _("Type"));
  column.value("doh", _("DNS over HTTPS (DoH)"));
  column.value("dot", _("DNS over TLS (DoT)"));
  column.value("udp", _("UDP (Unprotected DNS)"));
  column.value("tcp", _("TCP (Unprotected DNS over TCP)"));
  column.value("provider", _("The provider's DNS"));
  column.default = "doh";
  column.rmempty = false;
  keepUndrawn(column);
  rowOfProgram(column);

  column = table.option(form.Value, "server", _("Address"));
  Object.entries(main.DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    column.value(key, _(label));
  });
  // the provider's row has no address of its own
  ["doh", "dot", "udp", "tcp"].forEach((type) => column.depends("type", type));
  column.rmempty = false;
  keepUndrawn(column);
  rowOfProgram(column);
  column.validate = function (section_id, value) {
    const rowType = currentDnsRowType(
      this.map,
      section_id,
      PROGRAM_ROW,
      programServer().type,
    );
    const problem = dnsServerUriProblem(value, rowType);
    return problem === null ? true : problem;
  };
}

function currentDnsRowType(map, section_id, programRow, fallback) {
  if (section_id === programRow) {
    const existing = uci.get("svoboda", section_id, "type");
    return existing || fallback;
  }
  const found =
    map && map.root && map.lookupOption
      ? map.lookupOption("type", section_id)
      : null;
  if (found && found[0]) {
    const value = found[0].formvalue(found[1]);
    if (value != null && value !== "") return value;
    const loaded = found[0].load(found[1]);
    if (loaded) return loaded;
  }
  const stored = uci.get("svoboda", section_id, "type");
  return stored || fallback;
}

// dnsServerUriProblem mirrors model.ParseDNSServer: null when the setting is a usable
// DNS server (UDP, TCP, DoT, DoH; custom port, IPv6 brackets and DoH path kept), or the
// error text to show. QUIC DNS is stubbed out of this build and named as such.
function dnsServerUriProblem(raw, defaultType) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text) return _("DNS server address cannot be empty");
  if (text.includes("#"))
    return _("A DNS server address cannot contain a # fragment");
  if (text.includes("@"))
    return _(
      "Login and password (user:password@) are not allowed in a DNS server address",
    );
  if (/\s/.test(text)) return _("A DNS server address cannot contain spaces");

  const schemes = {
    udp: { transport: "udp", port: 53 },
    tcp: { transport: "tcp", port: 53 },
    tls: { transport: "tls", port: 853 },
    dot: { transport: "tls", port: 853 },
    https: { transport: "https", port: 443 },
    doh: { transport: "https", port: 443 },
  };
  let transport;
  let defaultPort;
  let rest = text;
  const schemeMatch = text.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (["quic", "h3", "http3"].includes(scheme)) {
      return _(
        "QUIC DNS is not included in this build: use udp://, tcp://, tls:// or https://",
      );
    }
    if (!schemes[scheme]) {
      return _(
        "Unsupported DNS scheme. Use udp://, tcp://, tls:// or https://",
      );
    }
    transport = schemes[scheme].transport;
    defaultPort = schemes[scheme].port;
    rest = schemeMatch[2];
  } else if (defaultType === "doh" || defaultType === "https") {
    transport = "https";
    defaultPort = 443;
  } else if (defaultType === "dot" || defaultType === "tls") {
    transport = "tls";
    defaultPort = 853;
  } else if (defaultType === "tcp") {
    transport = "tcp";
    defaultPort = 53;
  } else {
    transport = "udp";
    defaultPort = 53;
  }

  const slash = rest.indexOf("/");
  const authority = slash >= 0 ? rest.slice(0, slash) : rest;
  const path = slash >= 0 ? rest.slice(slash) : "";
  if (path.includes("?")) {
    return _(
      "Query parameters (?...) are not supported in DoH URLs by sing-box: use the path without a query",
    );
  }
  if (path && transport !== "https") {
    return _("A path (/...) is only used for DoH (https://) servers");
  }

  const ipv6 = (v) => {
    if (!v || !v.includes(":") || v.includes("%")) return false;
    const halves = v.split("::");
    if (halves.length > 2) return false;
    const groups = (t) => (t === "" ? [] : t.split(":"));
    const all = [
      ...groups(halves[0]),
      ...(halves.length === 2 ? groups(halves[1]) : []),
    ];
    if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
    return halves.length === 2 ? all.length <= 7 : all.length === 8;
  };
  const ipv4 = (v) => {
    const parts = v.split(".");
    if (parts.length !== 4) return false;
    return parts.every(
      (p) =>
        /^\d{1,3}$/.test(p) &&
        !(p.length > 1 && p[0] === "0") &&
        Number(p) <= 255,
    );
  };
  const validPort = (p) =>
    /^\d+$/.test(p) && Number(p) >= 1 && Number(p) <= 65535;

  let host = "";
  let port;
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0) return _("Invalid IPv6 address in brackets");
    host = authority.slice(1, end);
    if (!ipv6(host.split("%")[0])) return _("Invalid IPv6 address in brackets");
    const after = authority.slice(end + 1);
    if (after) {
      if (!after.startsWith(":"))
        return _(
          "Unexpected text after the closing bracket of the IPv6 address",
        );
      port = after.slice(1);
    }
  } else {
    const colons = authority.split(":").length - 1;
    if (colons === 0) host = authority;
    else if (colons === 1) {
      const at = authority.indexOf(":");
      host = authority.slice(0, at);
      port = authority.slice(at + 1);
    } else if (ipv6(authority)) host = authority;
    else
      return _(
        "An IPv6 address with a port must be written in brackets ([addr]:port)",
      );
  }
  if (!host) return _("DNS server host cannot be empty");
  if (
    !ipv4(host) &&
    !ipv6(host.split("%")[0]) &&
    !/^[A-Za-z0-9._-]+$/.test(host)
  ) {
    return _("Invalid DNS server host");
  }
  if (port !== undefined && !validPort(port)) {
    return _("The port must be a number from 1 to 65535");
  }
  return null;
}

function bootstrapDnsProblem(value) {
  const text = String(value == null ? "" : value).trim();
  if (text.includes("://") && !text.startsWith("udp://")) {
    return _(
      "Bootstrap DNS must be a literal IP address over plain UDP (no scheme or udp://)",
    );
  }
  const problem = dnsServerUriProblem(text, "udp");
  if (problem) return problem;
  const rest = text.startsWith("udp://") ? text.slice(6) : text;
  if (rest.includes("/")) return _("Bootstrap DNS must not have a path");
  let host = rest;
  if (rest.startsWith("[")) {
    const end = rest.indexOf("]");
    host = end >= 0 ? rest.slice(1, end) : rest;
  } else if (rest.split(":").length === 2) {
    host = rest.split(":")[0];
  }
  const octets = host.split(".");
  const isV4 =
    octets.length === 4 &&
    octets.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255);
  const isV6 = host.includes(":");
  if (!isV4 && !isV6)
    return _(
      "Bootstrap DNS must be a literal IPv4 or IPv6 address (not a domain name)",
    );
  if (host.includes("%"))
    return _("Bootstrap DNS must not have an IPv6 zone (%interface)");
  if (
    isV4 &&
    (Number(octets[0]) === 127 ||
      Number(octets[0]) === 0 ||
      Number(octets[0]) >= 224)
  ) {
    return _("Bootstrap DNS must not be a loopback or multicast address");
  }
  return null;
}

function isValidHostDomain(text) {
  const name = String(text).toLowerCase().replace(/^\./, "");
  if (!name || name.length > 253) return false;
  return name
    .split(".")
    .every(
      (label) =>
        label.length > 0 &&
        label.length <= 63 &&
        !label.startsWith("-") &&
        !label.endsWith("-") &&
        /^[a-z0-9-]+$/.test(label),
    );
}

// staticHostsProblem checks static_hosts_text as model.ParseStaticHosts does:
// "IP domain [domain...]" or "domain ip [ip...]", '#' comments, blank lines, 1000 lines.
function staticHostsProblem(text) {
  const input = String(text == null ? "" : text).replace(/\r\n/g, "\n");
  if (!input.trim()) return null;
  const cleanDomainJs = (token) => {
    let host = token.toLowerCase();
    const scheme = host.indexOf("://");
    if (scheme >= 0) {
      const s = host.slice(0, scheme);
      if (["http", "https", "ws", "wss", "ftp"].includes(s)) {
        host = host.slice(scheme + 3).split(/[/?#]/)[0];
        host = host.slice(host.lastIndexOf("@") + 1);
      } else return token;
    } else {
      host = host.split(/[/?#]/)[0];
    }
    host = host
      .replace(/^([^:]*):\d+$/, "$1")
      .replace(/^\*\./, "")
      .replace(/\.$/, "");
    return host;
  };
  const isIpv4 = (t) => {
    const parts = t.split(".");
    return (
      parts.length === 4 &&
      parts.every(
        (p) =>
          /^\d{1,3}$/.test(p) &&
          !(p.length > 1 && p[0] === "0") &&
          Number(p) <= 255,
      )
    );
  };
  const isIpv6Plain = (t) => {
    if (!t || !t.includes(":") || t.includes("%")) return false;
    const halves = t.split("::");
    if (halves.length > 2) return false;
    const groups = (s) => (s === "" ? [] : s.split(":"));
    const all = [
      ...groups(halves[0]),
      ...(halves.length === 2 ? groups(halves[1]) : []),
    ];
    if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
    return halves.length === 2 ? all.length <= 7 : all.length === 8;
  };
  const isIp = (t) => isIpv4(t) || isIpv6Plain(t);
  let count = 0;
  const lines = input.split("\n");
  for (let index = 0; index < lines.length; index++) {
    const tokens = lines[index]
      .split("#")[0]
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (!tokens.length) continue;
    count++;
    if (count > 1000) return _("Static hosts: at most 1000 lines are allowed");
    const checkDomain = (token) => {
      if (token.includes("*"))
        return _(
          "Line %s: wildcards (*.) are not supported for static hosts",
        ).format(index + 1);
      if (isIp(token))
        return _("Line %s: %s is an IP address, expected a domain").format(
          index + 1,
          token,
        );
      const cleaned = cleanDomainJs(token).replace(/^\./, "");
      if (!isValidHostDomain(cleaned))
        return _("Line %s: %s is not a valid domain name").format(
          index + 1,
          token,
        );
      return null;
    };
    if (isIp(tokens[0])) {
      if (tokens.length < 2)
        return _(
          "Line %s: an IP address needs at least one domain after it",
        ).format(index + 1);
      for (const token of tokens.slice(1)) {
        const error = checkDomain(token);
        if (error) return error;
      }
      if (tokens.length - 1 > 32)
        return _("Line %s: too many domains on one line (max 32)").format(
          index + 1,
        );
    } else {
      const error = checkDomain(tokens[0]);
      if (error) return error;
      const rest = tokens.slice(1);
      if (!rest.length || rest.some((token) => !isIp(token))) {
        return _(
          'Line %s: give "domain IP [IP...]" with at least one valid IP address',
        ).format(index + 1);
      }
    }
  }
  return null;
}

// routeSectionList fills a ListValue of route sections at draw time and keeps a saved
// value that is gone or off visible, so saving another field never drops or swaps it.
function fillRouteSectionChoices(field) {
  field.keylist = [];
  field.vallist = [];
  uci.sections("svoboda", "section").forEach((rule) => {
    const label = String(rule.label || "").trim() || rule[".name"];
    field.value(
      rule[".name"],
      rule.enabled === "0" ? _("%s (off)").format(label) : label,
    );
  });
}

function routeSectionListValue(
  section,
  tab,
  option,
  title,
  description,
  dependsField,
) {
  const o = section.taboption(tab, form.ListValue, option, title, description);
  fillRouteSectionChoices(o);
  const baseRender = form.ListValue.prototype.renderWidget;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    fillRouteSectionChoices(this);
    if (cfgvalue && !this.keylist.includes(cfgvalue)) {
      this.value(cfgvalue, _("%s (deleted)").format(cfgvalue));
    }
    if (typeof baseRender === "function") {
      return baseRender.call(this, section_id, option_index, cfgvalue);
    }
    return null;
  };
  if (dependsField) {
    o.depends(dependsField, "1");
    o.retain = true;
  }
  o.rmempty = false;
  return o;
}

// DNS: which servers are asked and what the devices get
function dnsTab(section) {
  dnsServersTable(section);

  let o = section.taboption(
    "dns",
    form.ListValue,
    "dns_mode",
    _("How the DNS servers are asked"),
    _(
      "In their order: a server is asked only when the ones above it do not answer. The fastest first: the server that answered fastest lately is asked, the next fastest when it does not answer.",
    ),
  );
  o.value("order", _("In their order"));
  o.value("fastest", _("The fastest first"));
  o.default = "order";
  o.rmempty = false;

  // The names of the lists get a FakeIP IPv4 address in every mode, and never an IPv6 one:
  // the servers resolve them, in either family
  o = section.taboption(
    "dns",
    form.ListValue,
    "dns_addresses",
    _("Addresses in DNS answers"),
    _(
      "Which addresses the devices and the router get for names outside the lists. The names of the lists always get an IPv4 address of prohod (FakeIP), never an IPv6 one",
    ),
  );
  o.value(
    "prefer_ipv4",
    _("Prefer IPv4: IPv6 only for a name without IPv4 (default)"),
  );
  o.value("ipv4_only", _("IPv4 only"));
  o.value("both", _("IPv4 and IPv6: the device chooses"));
  o.default = "prefer_ipv4";
  o.rmempty = false;

  // A name of the lists has a FakeIP address; what a question of another type gets is a choice:
  // nothing (it stays on the router), what the DNS servers above say, or what one DNS server
  // says when asked through the servers of the rule the name belongs to
  o = section.taboption(
    "dns",
    form.ListValue,
    "dns_other_types",
    _("Other DNS records of the names of the lists"),
    _(
      "What a question for a record other than an address (MX, TXT, SRV, NS, CNAME and so on) gets for a name of the lists. The address of such a name is always an address of prohod (FakeIP), and HTTPS and SVCB records are refused for every name",
    ),
  );
  o.value("empty", _("No record: the question stays on the router (default)"));
  o.value(
    "servers",
    _("From the DNS servers above, as for names outside the lists"),
  );
  o.value(
    "rule",
    _("From a DNS server asked through the servers of the name's rule"),
  );
  o.default = "empty";
  o.rmempty = false;

  o = section.taboption(
    "dns",
    form.ListValue,
    "rule_dns_type",
    _("DNS server through the rules: type"),
  );
  o.value("doh", _("DNS over HTTPS (DoH)"));
  o.value("dot", _("DNS over TLS (DoT)"));
  o.value("udp", _("UDP (Unprotected DNS)"));
  o.default = "doh";
  o.rmempty = false;
  o.depends("dns_other_types", "rule");
  o.retain = true;

  o = section.taboption(
    "dns",
    form.Value,
    "rule_dns_server",
    _("DNS server through the rules: address"),
    _(
      "Each rule asks this server through the server it uses now, the same way its traffic goes. Exceptions: a rule with only Directly asks the DNS servers above, and a rule that blocks gives no record. UDP works only through servers that carry UDP",
    ),
  );
  Object.entries(main.DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    o.value(key, _(label));
  });
  o.default = Object.keys(main.DNS_SERVER_OPTIONS)[0] || "1.1.1.1";
  o.rmempty = false;
  o.depends("dns_other_types", "rule");
  o.retain = true;
  o.validate = function (section_id, value) {
    const validation = main.validateDNS(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.taboption(
    "dns",
    form.Flag,
    "dont_touch_dhcp",
    _("Dont Touch My DHCP!"),
    _(
      "prohod leaves dnsmasq alone. The lists of domains then work only if you send the network's DNS to 127.0.0.42 yourself, as the only server; while prohod is stopped, no name is resolved then",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.taboption(
    "dns",
    form.DynamicList,
    "bootstrap_dns_server",
    _("Bootstrap DNS servers"),
    _(
      "1 to 4 literal IPv4 or IPv6 addresses (optional port, UDP only): they resolve the names of the DoH and DoT servers above and stay direct when main DNS goes through a route section. Leave the default if unsure",
    ),
  );
  o.default = "77.88.8.8";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (value != null && String(value).trim() !== "") {
      const problem = bootstrapDnsProblem(value);
      if (problem) return problem;
    }
    const all =
      typeof this.formvalue === "function" ? this.formvalue(section_id) : null;
    const filled = Array.isArray(all)
      ? all.filter((item) => String(item == null ? "" : item).trim() !== "")
      : all != null && String(all).trim() !== ""
        ? [all]
        : [];
    if (filled.length > 4) {
      return _("At most 4 bootstrap DNS servers are supported");
    }
    return true;
  };

  o = section.taboption(
    "dns",
    form.Flag,
    "dns_detour_enabled",
    _("Send main DNS through a rule"),
    _(
      "The DNS servers above are reached through the outbound of a route section. Bootstrap DNS, the provider DNS and FakeIP stay direct so proxy and DNS server names never resolve in a circle",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  routeSectionListValue(
    section,
    "dns",
    "dns_detour_section",
    _("Route section for DNS"),
    _(
      "A route section with servers (not Direct or Block only). Its selector outbound carries the queries of the DNS servers above",
    ),
    "dns_detour_enabled",
  ).validate = function (section_id, value) {
    if (!value) return _("Choose a route section for the DNS servers");
    return true;
  };

  o = section.taboption(
    "dns",
    form.ListValue,
    "unmatched_dns_mode",
    _("DNS of names outside the lists"),
    _(
      "Where names not matched by DNS rules are resolved. Direct sends them straight to the bootstrap and provider DNS servers (never through dnsmasq, so no loop); main DNS sends them to the DNS servers above",
    ),
  );
  o.value("prohod", _("Through the main DNS servers above (default)"));
  o.value(
    "direct",
    _("Directly through bootstrap and provider DNS (bypass main DNS group)"),
  );
  o.default = "prohod";
  o.rmempty = false;

  o = section.taboption(
    "dns",
    form.TextValue,
    "static_hosts_text",
    _("Static hosts"),
    _(
      'Fixed IP answers for exact names, one entry per line: either "IP domain [domain...]" as in /etc/hosts or "domain IP [IP...]". \'#\' starts a comment. These answers win over FakeIP and DNS rules',
    ),
  );
  o.rmempty = true;
  o.validate = function (section_id, value) {
    const problem = staticHostsProblem(value);
    return problem === null ? true : problem;
  };
}

// Network: whose traffic podkop takes, what it leaves alone, and the way out of its own
function networkTab(section) {
  let o = section.taboption(
    "network",
    widgets.DeviceSelect,
    "source_network_interfaces",
    _("Source Network Interface"),
    _("The devices behind these interfaces go through prohod"),
  );
  o.default = "br-lan";
  o.multiple = true;
  devices.forRole(o, "lan");

  o = section.taboption(
    "network",
    form.DynamicList,
    "routing_excluded_ips",
    _("Routing Excluded IPs"),
    _("Specify a local IP address to be excluded from routing"),
  );
  o.placeholder = "192.168.1.3";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    // Optional
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateIP(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.taboption(
    "network",
    form.ListValue,
    "ipv6_routing",
    _("IPv6 traffic"),
    _(
      "Through prohod: IPv6 to the IPv6 subnets of the lists goes by their rules, as IPv4 does (the servers of a rule need IPv6 for it). The names of the lists are not affected: their traffic goes as IPv4. Devices routed whole are routed by IPv4 only",
    ),
  );
  o.value("bypass", _("Past prohod (default)"));
  o.value("podkop", _("Through prohod"));
  o.default = "bypass";
  o.rmempty = false;

  o = section.taboption(
    "network",
    form.Flag,
    "disable_quic",
    _("Disable QUIC"),
    _(
      "Disable the QUIC protocol to improve compatibility or fix issues with video streaming",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.taboption(
    "network",
    form.Flag,
    "exclude_ntp",
    _("Exclude NTP"),
    _(
      "Exclude NTP protocol traffic from the tunnel to prevent it from being routed through the proxy or VPN",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.taboption(
    "network",
    form.Flag,
    "enable_output_network_interface",
    _("Enable Output Network Interface"),
    _(
      "Without it, prohod's own connections go where the routing of the router sends them (mwan3 included)",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  o = section.taboption(
    "network",
    widgets.DeviceSelect,
    "output_network_interface",
    _("Output Network Interface"),
    _(
      "Every connection of prohod goes out through this WAN or tunnel, whatever the routing of the router says",
    ),
  );
  o.multiple = false;
  // (no "retain": createSettingsContent)
  o.depends("enable_output_network_interface", "1");
  devices.forRole(o, "out");
}

// Checks: how the servers are judged, and what is tried where one is blocked
function checksTab(section, singBoxFeatures) {
  let o = section.taboption(
    "checks",
    form.ListValue,
    "urltest_check_interval",
    _("Server check interval"),
    _(
      "At one minute the checks of one server take about 30 MB of traffic a day, those of 50 servers about 1.5 GB. On a line with a data cap choose 5 minutes: a fifth of that",
    ),
  );
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    this.value("30s", _("Every 30 seconds"));
    this.value("1m", _("Every 1 minute"));
    this.value("3m", _("Every 3 minutes"));
    this.value("5m", _("Every 5 minutes"));
    // an interval set by hand stays shown
    if (cfgvalue && !this.keylist.includes(cfgvalue)) {
      this.value(cfgvalue, cfgvalue);
    }
    return form.ListValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.default = "1m";
  o.rmempty = false;

  // The check of the servers: one for the servers of every rule (urltest of sing-box). The
  // rounds take the URLs in turn; the delay of a server is the median of a cycle of them.
  o = section.taboption(
    "checks",
    form.DynamicList,
    "urltest_testing_url",
    _("Server check URLs"),
    _(
      "Pages requested through each server, one per round, to measure its delay. Use pages of different companies, so that one slow page does not change the choice. A server through which two of them do not answer counts as unavailable",
    ),
  );
  o.value(
    "https://www.gstatic.com/generate_204",
    "https://www.gstatic.com/generate_204 (Google)",
  );
  o.value(
    "https://cp.cloudflare.com/generate_204",
    "https://cp.cloudflare.com/generate_204 (Cloudflare)",
  );
  o.value(
    "https://captive.apple.com/hotspot-detect.html",
    "https://captive.apple.com/hotspot-detect.html (Apple)",
  );
  o.value(
    "https://detectportal.firefox.com/success.txt",
    "https://detectportal.firefox.com/success.txt (Fastly)",
  );
  o.value(
    "https://www.apple.com/library/test/success.html",
    "https://www.apple.com/library/test/success.html (Akamai)",
  );
  o.default = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
    "https://captive.apple.com/hotspot-detect.html",
    "https://detectportal.firefox.com/success.txt",
    "https://www.apple.com/library/test/success.html",
  ];
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateUrl(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };

  o = section.taboption(
    "checks",
    form.Value,
    "urltest_tolerance",
    _("Server check tolerance, ms"),
    _("The server in use changes only for one faster by this much"),
  );
  o.default = "50";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const parsed = parseFloat(value);

    if (
      /^[0-9]+$/.test(value) &&
      !isNaN(parsed) &&
      isFinite(parsed) &&
      parsed >= 50 &&
      parsed <= 1000
    ) {
      return true;
    }

    return _("Must be a number in the range of 50 - 1000");
  };

  if (singBoxFeatures.includes("urltest.download_url")) {
    o = section.taboption(
      "checks",
      form.ListValue,
      "urltest_download_check",
      _("Download Check"),
      _(
        "Before switching to a server, 64 KiB is downloaded through it, so a server that freezes connections after about 16 KB is skipped",
      ),
    );
    o.value("default", _("Default"));
    o.value("off", _("Disabled"));
    o.value("custom", _("Custom URL"));
    o.default = "default";

    o = section.taboption(
      "checks",
      form.Value,
      "urltest_download_url",
      _("Download Check URL"),
      _("The URL must serve at least 64 KiB or announce a shorter length"),
    );
    Object.entries(main.URLTEST_DOWNLOAD_URL_OPTIONS).forEach(
      ([key, label]) => {
        o.value(key, _(label));
      },
    );
    o.default = "https://speed.cloudflare.com/__down?bytes=65536";
    o.rmempty = false;
    o.depends("urltest_download_check", "custom");
    o.retain = true;

    o.validate = function (section_id, value) {
      if (!value || value.length === 0) {
        return true;
      }

      const validation = main.validateUrl(value);

      if (validation.valid) {
        return true;
      }

      return validation.message;
    };
  }

  if (singBoxFeatures.includes("tls.cipher-order")) {
    // the backend names the feature on a CPU without the AES instructions: elsewhere the setting
    // does nothing. Two choices: whatever is stored beside aes_first ("auto" and "chacha20_first" of
    // 0.8.25 to 0.8.28) means the default, is shown as it, and stays in the file until the user
    // chooses (LuCI would remove it with a save that changed nothing).
    o = section.taboption(
      "checks",
      form.ListValue,
      "tls_cipher_order",
      _("Encryption of connections to servers"),
      _(
        "The processor of this router has no AES instructions, so ChaCha20 is about twice as fast here. The server has the last word: some sites choose AES anyway. With ChaCha20, links with the fingerprints safari, ios, qq, 360 and android connect with the fingerprint of Chrome",
      ),
    );
    o.value("", _("ChaCha20 (default)"));
    o.value("aes_first", _("AES (as a desktop browser)"));
    o.rmempty = true;
    const stored = (section_id) =>
      uci.get("svoboda", section_id, "tls_cipher_order") === "aes_first"
        ? "aes_first"
        : "";
    o.load = stored;
    o.remove = function (section_id) {
      if (stored(section_id)) {
        return form.ListValue.prototype.remove.apply(this, arguments);
      }
    };
  }

  // "Find a mask" on the dashboard tries its built-in names and, in turn with them, the names of a
  // public whitelists; the backend downloads them for each search and keeps the last copies in RAM
  o = section.taboption(
    "checks",
    form.Flag,
    "mask_list",
    _("Public lists of masks"),
    _(
      "“Find a mask” on the dashboard also tries the names of public whitelists, downloaded for each search directly or through your servers. Off: only the built-in names",
    ),
  );
  o.default = "1";
  o.rmempty = false;

  // the defaults are those of the backend (model.DefaultMaskLists): an empty list is them
  o = section.taboption(
    "checks",
    form.DynamicList,
    "mask_list_url",
    _("Addresses of the lists of masks"),
    _(
      "One host name per line in each list; their names are tried in turn with the built-in ones. Empty: the lists of Runnin4ik/dpi-detector and cheburcheck.ru",
    ),
  );
  o.default = MASK_LISTS;
  o.placeholder = "https://example.com/whitelist.txt";
  o.rmempty = true;
  o.depends("mask_list", "1");
  o.retain = true;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }

    const validation = main.validateUrl(value);

    if (validation.valid) {
      return true;
    }

    return validation.message;
  };
}

// Advanced: what hardly anybody changes
function advancedTab(section, singBoxFeatures) {
  let o = section.taboption(
    "advanced",
    form.ListValue,
    "update_interval",
    _("List Update Frequency"),
    _(
      "How often the lists of domains and subnets are downloaded again. A subscription has an interval of its own",
    ),
  );
  o.value("1h", _("Every hour"));
  o.value("3h", _("Every 3 hours"));
  o.value("12h", _("Every 12 hours"));
  o.value("1d", _("Every day"));
  o.value("3d", _("Every 3 days"));
  o.default = "1d";
  o.rmempty = false;

  o = section.taboption(
    "advanced",
    form.Flag,
    "enable_yacd",
    _("Enable YACD"),
    _(
      "The web panel of sing-box, opened from the devices chosen below; without it the panel's API is reached from the router only",
    ),
  );
  o.default = "0";
  o.rmempty = false;

  // The API of YACD listens on every address, and the firewall of the backend lets in only
  // these devices (and the router itself); none chosen: the devices of the sources
  o = section.taboption(
    "advanced",
    widgets.DeviceSelect,
    "yacd_interfaces",
    _("YACD Network Interfaces"),
    _(
      "The devices YACD is opened from; with none chosen, those of Source Network Interface on the tab Network. A device of the WAN also needs its port 9090 opened in the firewall of the router",
    ),
  );
  o.depends("enable_yacd", "1");
  o.retain = true;
  o.multiple = true;
  // none is a value: the backend takes the devices of the sources then. Settings of podkop
  // 0.7 have no such option, and a field that asked for one refused every save of the page,
  // of any tab (issue #6)
  o.optional = true;
  o.rmempty = true;
  // only the devices with an address of their own: the firewall lets in the device a
  // connection comes in through, which is the one with the address (a bridge, not its
  // ports)
  devices.forRole(o, "yacd");

  o = section.taboption(
    "advanced",
    form.Value,
    "yacd_secret_key",
    _("YACD Secret Key"),
    _("The key YACD asks for; the links below carry it"),
  );
  o.depends("enable_yacd", "1");
  o.rmempty = false;
  // (the backend keeps a key in it with YACD off too, and makes one when there is none)
  o.retain = true;

  // The links that open YACD logged in: an address of each device of YACD, from the
  // settings as they were saved
  o = section.taboption(
    "advanced",
    form.DummyValue,
    "_yacd_links",
    _("YACD Links"),
  );
  o.depends("enable_yacd", "1");
  o.load = function (section_id) {
    const enabled = uci.get("svoboda", section_id, "enable_yacd") === "1";
    const secret = uci.get("svoboda", section_id, "yacd_secret_key") || "";
    let names = L.toArray(uci.get("svoboda", section_id, "yacd_interfaces"));
    if (!names.length) {
      names = L.toArray(
        uci.get("svoboda", section_id, "source_network_interfaces"),
      );
    }
    if (!names.length) {
      names = ["br-lan"];
    }
    // a name of a network of netifd stands for its device of layer 3, as in the backend
    return Promise.all([network.getDevices(), network.getNetworks()]).then(
      ([all, networks]) => {
        const addresses = names.flatMap((name) => {
          const net = networks.find(
            (candidate) => candidate.getName() === name.replace(/^@/, ""),
          );
          const device =
            (net && net.getL3Device()) ||
            all.find((candidate) => candidate.getName() === name);
          return device ? device.getIPAddrs() : [];
        });
        this.links =
          enabled && secret ? main.getYacdLinks(addresses, secret) : [];
      },
    );
  };
  o.renderWidget = function () {
    if (!this.links.length) {
      return E("em", {}, [_("The links appear here after Save & Apply")]);
    }
    return E(
      "div",
      {},
      this.links.map((link) =>
        E("div", { style: "overflow-wrap: anywhere" }, [
          E("a", { href: link, target: "_blank", rel: "noopener" }, [link]),
        ]),
      ),
    );
  };

  o = section.taboption(
    "advanced",
    form.ListValue,
    "log_level",
    _("Log Level"),
  );
  o.value("trace", "Trace");
  o.value("debug", "Debug");
  o.value("info", "Info");
  o.value("warn", "Warn");
  o.value("error", "Error");
  o.value("fatal", "Fatal");
  o.value("panic", "Panic");
  o.default = "warn";
  o.rmempty = false;

  // a path in RAM loses what the cache keeps at every reboot, and podkop 0.8.8–0.8.24 wrote one
  // when they converted podkop 0.7's settings (its default config named one), so many routers
  // have it without anyone choosing it: the line under the field says what it costs, and follows
  // the field before it is saved. The path is judged here; the global check and the dashboard ask
  // the filesystem (the backend's dataplane.OnRAM).
  const cacheDescription = _(
    "Select or enter path for the cache file: FakeIP addresses and downloaded lists. Change this ONLY if you know what you are doing",
  );
  const cacheWarning = _(
    "⚠️ /tmp and /var are in RAM: after a reboot or a power cut the names of the lists get their real addresses until the lists are downloaded again, and the FakeIP addresses and the choices made in the dashboard are lost. Flash keeps them. Prohod 0.8.8–0.8.24 set this path when they converted the settings of prohod 0.7",
  );
  const cacheInRAM = (value) =>
    /^\/(tmp|var|dev\/shm)(\/|$)/.test(String(value || ""));
  o = section.taboption(
    "advanced",
    form.Value,
    "cache_path",
    _("Cache File Path"),
    cacheDescription,
  );
  o.value("/var/run/prohod/cache.db", "RAM (/var/run/prohod/cache.db)");
  o.value("/usr/share/prohod/cache.db", "Flash (/usr/share/prohod/cache.db)");
  o.default = "/usr/share/prohod/cache.db";
  o.rmempty = false;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.description = cacheInRAM(cfgvalue != null ? cfgvalue : this.default)
      ? cacheWarning
      : cacheDescription;
    return form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.onchange = function (ev, section_id, value) {
    const line = document.querySelector(
      "#cbi-svoboda-" + section_id + "-cache_path .cbi-value-description",
    );
    if (line)
      line.textContent = cacheInRAM(value) ? cacheWarning : cacheDescription;
  };
  o.validate = function (section_id, value) {
    if (!value) {
      return _("Cache file path cannot be empty");
    }

    if (!value.startsWith("/")) {
      return _("Path must be absolute (start with /)");
    }

    if (!value.endsWith("cache.db")) {
      return _("Path must end with cache.db");
    }

    const parts = value.split("/").filter(Boolean);
    if (parts.length < 2) {
      return _("Path must contain at least one directory (like /tmp/cache.db)");
    }

    return true;
  };

  o = section.taboption(
    "advanced",
    form.Value,
    "dns_rewrite_ttl",
    _("DNS Rewrite TTL"),
    _(
      "How many seconds devices remember prohod's address for a site of the lists (default: 60)",
    ),
  );
  o.default = "60";
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (!value) {
      return _("TTL value cannot be empty");
    }

    // a whole number of seconds, as sing-box takes it: "60s" or "1.5" would have it refuse the
    // whole configuration (the backend uses 60 for them, with a warning)
    if (!/^\s*\+?\d+\s*$/.test(value) || Number(value) > 4294967295) {
      return _("TTL must be a whole number of seconds");
    }

    return true;
  };

  // the way back from the new way sing-box moves the data of Hysteria2 (0.8.30); off writes nothing,
  // no option is the new way
  o = section.taboption(
    "advanced",
    form.Flag,
    "hysteria2_old_mode",
    _("Previous mode of Hysteria2"),
    _(
      "Turn it on if Hysteria2 misbehaves after the update to 0.8.30: prohod then moves the data of Hysteria2 servers the way it did before, which loads the processor more and can be slower",
    ),
  );

  // only podkop-exp-full has the outbound of Tor; off writes nothing, no option is off
  if (singBoxFeatures.includes("outbounds.full")) {
    o = section.taboption(
      "advanced",
      form.Flag,
      "tor_unrestricted",
      _("Let a Tor server start other programs"),
      _(
        "For a Tor server given as JSON: bridges (obfs4), a program of its own, extra arguments. They run as root, so turn it on only for a JSON you trust. Servers of a subscription never get this",
      ),
    );
  }
}

// The tab Settings in four inner tabs of LuCI, first what is changed often.
//
// A field its condition hides keeps its value ("retain"), as those of the tab BitTorrent do: LuCI
// takes the value of a hidden field out of the settings with the next save, whatever that save was
// for. Only where the backend reads the option under the same condition: it follows
// output_network_interface with the switch off too, so that one goes with the switch.
function createSettingsContent(section, singBoxFeatures = []) {
  section.tab("dns", _("DNS"));
  section.tab("network", _("Network"));
  section.tab("checks", _("Checks"));
  section.tab("advanced", _("Advanced"));

  dnsTab(section);
  networkTab(section);
  checksTab(section, singBoxFeatures);
  advancedTab(section, singBoxFeatures);

  // A section with tabs draws only the fields that have one, and a save takes a field that is not
  // drawn for a hidden one and deletes its value (form.js: isActive, parse). So the page does not
  // open with a field that has no tab (section.option instead of section.taboption).
  const astray = section.children.filter((field) => !field.tab);
  if (astray.length) {
    throw new Error(
      "settings.js: no tab for " +
        astray.map((field) => field.option).join(", ") +
        ": the next save would delete its value",
    );
  }
}

const EntryPoint = {
  createSettingsContent,
};

return baseclass.extend(EntryPoint);
