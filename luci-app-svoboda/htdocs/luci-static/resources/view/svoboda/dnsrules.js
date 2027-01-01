"use strict";
"require form";
"require baseclass";
"require uci";
"require ui";

// DNS-only rules ("config dns_rule"): names whose DNS questions go to the resolvers
// listed on the rule, with no route rule, no member rows and no FakeIP forced on them.
// The UCI section name (not the label) is the identity from which the backend makes
// its DNS tags, so a label can be renamed freely.

function asList(value) {
  if (value == null || value === "") return [];
  if (Array.isArray(value))
    return value.map((item) => String(item)).filter((item) => item !== "");
  return String(value)
    .split(/[\s,]+/)
    .filter((item) => item !== "");
}

function isIpv4Text(value) {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every(
    (part) =>
      /^\d{1,3}$/.test(part) &&
      !(part.length > 1 && part[0] === "0") &&
      Number(part) <= 255,
  );
}

function isIpv6Text(value) {
  if (!value || !value.includes(":") || value.includes("%")) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const groups = (text) => (text === "" ? [] : text.split(":"));
  const all = [
    ...groups(halves[0]),
    ...(halves.length === 2 ? groups(halves[1]) : []),
  ];
  if (!all.every((group) => /^[0-9a-fA-F]{1,4}$/.test(group))) return false;
  return halves.length === 2 ? all.length <= 7 : all.length === 8;
}

function isDomainSuffixText(text) {
  const name = text.startsWith(".") ? text.slice(1) : text;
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

// cleanDomainName makes the same name of a token as model.CleanDomain plus leading-dot
// removal: lower case, browser URL scheme/port/path and "*." stripped.
function cleanDomainName(token) {
  let host = token.toLowerCase();
  const scheme = host.indexOf("://");
  if (scheme >= 0) {
    const kind = host.slice(0, scheme);
    if (["http", "https", "ws", "wss", "ftp"].includes(kind)) {
      host = host.slice(scheme + 3).split(/[/?#]/)[0];
      host = host.slice(host.lastIndexOf("@") + 1);
    } else {
      return token;
    }
  } else {
    host = host.split(/[/?#]/)[0];
  }
  host = host
    .replace(/^([^:]*):\d+$/, "$1")
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
  host = host.replace(/^\./, "");
  if (isIpv4Text(host) || isIpv6Text(host)) return token;
  return host;
}

function domainTokenProblem(token) {
  const raw = String(token == null ? "" : token).trim();
  if (!raw) return _("Domain cannot be empty");
  const cleaned = cleanDomainName(raw);
  if (
    !isDomainSuffixText(cleaned) ||
    isIpv4Text(cleaned) ||
    isIpv6Text(cleaned)
  ) {
    return _("Invalid domain name: %s").format(raw);
  }
  return null;
}

// ruleDomainsTextProblem checks every non-comment token of user_domains_text and that
// at least one domain is given between user_domains and user_domains_text.
function ruleDomainsTextProblem(text, otherDomains) {
  for (const rawLine of String(text == null ? "" : text)
    .replace(/\r\n/g, "\n")
    .split("\n")) {
    let line = rawLine;
    const comment = line.indexOf("//");
    if (comment >= 0 && (comment === 0 || line[comment - 1] !== ":")) {
      line = line.slice(0, comment);
    }
    for (const part of line.split(/[,\s]+/)) {
      if (!part) continue;
      const problem = domainTokenProblem(part);
      if (problem) return problem;
    }
  }
  let count = 0;
  asList(otherDomains).forEach((item) => {
    if (!domainTokenProblem(item)) count++;
  });
  String(text == null ? "" : text)
    .split(/\r?\n/)
    .forEach((rawLine) => {
      let line = rawLine;
      const comment = line.indexOf("//");
      if (comment >= 0 && (comment === 0 || line[comment - 1] !== ":"))
        line = line.slice(0, comment);
      line.split(/[,\s]+/).forEach((part) => {
        if (part && !domainTokenProblem(part)) count++;
      });
    });
  if (count === 0)
    return _(
      "Give at least one domain for this DNS rule (Domains or Domain text)",
    );
  return null;
}

// dnsUriProblem checks one DNS server URI of dns_server as model.ParseDNSServer does.
function dnsUriProblem(raw) {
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
  let transport = "udp";
  let rest = text;
  const schemeMatch = text.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (["quic", "h3", "http3"].includes(scheme)) {
      return _(
        "QUIC DNS is not included in this build: use udp://, tcp://, tls:// or https://",
      );
    }
    if (!schemes[scheme])
      return _(
        "Unsupported DNS scheme. Use udp://, tcp://, tls:// or https://",
      );
    transport = schemes[scheme].transport;
    rest = schemeMatch[2];
  }

  const slash = rest.indexOf("/");
  const authority = slash >= 0 ? rest.slice(0, slash) : rest;
  const path = slash >= 0 ? rest.slice(slash) : "";
  if (path.includes("?"))
    return _(
      "Query parameters (?...) are not supported in DoH URLs by sing-box: use the path without a query",
    );
  if (path && transport !== "https")
    return _("A path (/...) is only used for DoH (https://) servers");

  let host = "";
  let port;
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end < 0) return _("Invalid IPv6 address in brackets");
    host = authority.slice(1, end);
    if (!isIpv6Text(host.split("%")[0]))
      return _("Invalid IPv6 address in brackets");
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
    } else if (isIpv6Text(authority)) host = authority;
    else
      return _(
        "An IPv6 address with a port must be written in brackets ([addr]:port)",
      );
  }
  if (!host) return _("DNS server host cannot be empty");
  if (
    !isIpv4Text(host) &&
    !isIpv6Text(host.split("%")[0]) &&
    !/^[A-Za-z0-9._-]+$/.test(host)
  ) {
    return _("Invalid DNS server host");
  }
  if (
    port !== undefined &&
    (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)
  ) {
    return _("The port must be a number from 1 to 65535");
  }
  return null;
}

function dnsServersProblem(value) {
  const list = asList(value)
    .map((item) => item.trim())
    .filter(Boolean);
  if (list.length < 1 || list.length > 4) {
    return _("Give from 1 to 4 DNS servers for this DNS rule");
  }
  for (const item of list) {
    const problem = dnsUriProblem(item);
    if (problem) return problem;
  }
  return null;
}

function currentFieldValue(map, section_id, option) {
  const found =
    map && map.root && map.lookupOption
      ? map.lookupOption(option, section_id)
      : null;
  if (found && found[0]) {
    const value = found[0].formvalue(found[1]);
    if (value !== null && value !== undefined) return value;
    const data = found[0].cfgvalue(found[1]);
    if (data !== undefined) return data;
  }
  return uci.get("svoboda", section_id, option);
}

function fillRouteSections(field, section_id) {
  field.keylist = [];
  field.vallist = [];
  uci.sections("svoboda", "section").forEach((rule) => {
    const label = String(rule.label || "").trim() || rule[".name"];
    field.value(
      rule[".name"],
      rule.enabled === "0" ? _("%s (off)").format(label) : label,
    );
  });
  const current = currentFieldValue(field.map, section_id, field.option);
  const chosen = current || null;
  if (chosen && !field.keylist.includes(chosen)) {
    field.value(chosen, _("%s (deleted)").format(chosen));
  }
}

function summaryOf(section_id) {
  const servers = asList(uci.get("svoboda", section_id, "dns_server"));
  const domains = asList(uci.get("svoboda", section_id, "user_domains")).length;
  const text = String(
    uci.get("svoboda", section_id, "user_domains_text") || "",
  );
  const lines = text
    .split(/\r?\n/)
    .filter((line) => line.replace(/\/\/.*$/, "").trim() !== "");
  const count = domains + lines.length;
  return _("Servers: %s — domain lines: %d").format(
    servers.join(", ") || _("none"),
    count,
  );
}

// createDnsRulesContent fills a form.GridSection of UCI type "dns_rule".
// Mount it on a GridSection of its own ("prohodMap.section(form.GridSection, 'dns_rule', ...)").
function createDnsRulesContent(section) {
  section.anonymous = false;
  section.addremove = true;
  section.sortable = false;
  section.modaltitle = function (section_id) {
    const label = uci.get("svoboda", section_id, "label") || section_id;
    return _("DNS rules") + " » " + "%h".format("%h".format(label));
  };
  section.renderSectionPlaceholder = function () {
    return E("em", {}, [_("No DNS rules yet: press Add")]);
  };

  let o = section.option(form.Flag, "enabled", _("On"));
  o.modalonly = false;
  o.editable = true;
  o.default = "1";
  o.rmempty = false;

  o = section.option(
    form.Value,
    "label",
    _("Label"),
    _("Display name on this page; the section name stays the identity"),
  );
  o.modalonly = false;

  o = section.option(form.DummyValue, "_summary", _("Servers and domains"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    return summaryOf(section_id);
  };

  o = section.option(
    form.DynamicList,
    "user_domains",
    _("Domains"),
    _(
      "Domain suffixes, one per item: .example.com and example.com both match the domain and its subdomains",
    ),
  );
  o.modalonly = true;
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (value == null || String(value).trim() === "") return true;
    const problem = domainTokenProblem(value);
    return problem === null ? true : problem;
  };

  o = section.option(
    form.TextValue,
    "user_domains_text",
    _("Domain text"),
    _(
      "Newline-separated domain suffixes; // starts a comment. At least one domain in Domains or Domain text is needed",
    ),
  );
  o.modalonly = true;
  o.rmempty = false;
  o.validate = function (section_id, value) {
    const others = currentFieldValue(this.map, section_id, "user_domains");
    const problem = ruleDomainsTextProblem(value, others);
    return problem === null ? true : problem;
  };

  o = section.option(
    form.DynamicList,
    "dns_server",
    _("DNS servers"),
    _(
      "1 to 4 resolvers: udp://host:port, tcp://host:port, tls://host:port, https://host/path or plain host[:port][/path]",
    ),
  );
  o.modalonly = true;
  o.rmempty = false;
  o.validate = function (section_id, value) {
    if (value == null || String(value).trim() === "") {
      const all = asList(currentFieldValue(this.map, section_id, "dns_server"));
      if (!all.length)
        return _("Give from 1 to 4 DNS servers for this DNS rule");
    } else {
      const problem = dnsUriProblem(value);
      if (problem) return problem;
    }
    const list = asList(currentFieldValue(this.map, section_id, "dns_server"));
    if (list.length > 4)
      return _("Give at most 4 DNS servers for this DNS rule");
    return true;
  };

  o = section.option(
    form.ListValue,
    "dns_fallback_strategy",
    _("DNS server order"),
    _(
      "In order: each server is asked in its turn when the ones before it do not answer. Fastest first: servers with the shortest recent response times are asked first",
    ),
  );
  o.value("order", _("In order (fallback to the next)"));
  o.value("fastest", _("Fastest first (by recent response time)"));
  o.default = "order";
  o.modalonly = true;
  o.rmempty = false;

  o = section.option(
    form.Flag,
    "dns_detour_enabled",
    _("Reach DNS through a route section"),
    _(
      "These DNS servers are asked through the selector outbound of a route section; bootstrap DNS stays direct",
    ),
  );
  o.default = "0";
  o.modalonly = true;
  o.rmempty = false;

  o = section.option(
    form.ListValue,
    "dns_detour_section",
    _("Route section for these DNS servers"),
  );
  fillRouteSections(o, "settings");
  o.modalonly = true;
  o.retain = true;
  o.depends("dns_detour_enabled", "1");
  o.rmempty = false;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    fillRouteSections(this, section_id);
    if (cfgvalue && !this.keylist.includes(cfgvalue)) {
      this.value(cfgvalue, _("%s (deleted)").format(cfgvalue));
    }
    if (typeof form.ListValue.prototype.renderWidget === "function") {
      return form.ListValue.prototype.renderWidget.call(
        this,
        section_id,
        option_index,
        cfgvalue,
      );
    }
    return null;
  };
  o.validate = function (section_id, value) {
    const enabled = currentFieldValue(
      this.map,
      section_id,
      "dns_detour_enabled",
    );
    if ((enabled === "1" || enabled === true || enabled === 1) && !value) {
      return _("Choose a route section or turn the DNS detour off");
    }
    return true;
  };

  return section;
}

const EntryPoint = {
  createDnsRulesContent,
  // pure validators (return { valid, message }), also used by the tests
  validateDnsUriValue(value) {
    const problem = dnsUriProblem(value);
    return { valid: problem === null, message: problem || _("Valid") };
  },
  validateDnsServers(values) {
    const problem = dnsServersProblem(values);
    return { valid: problem === null, message: problem || _("Valid") };
  },
  validateDnsRuleDomains(list, text) {
    const problem = ruleDomainsTextProblem(text || "", list || []);
    return { valid: problem === null, message: problem || _("Valid") };
  },
};

return baseclass.extend(EntryPoint);
