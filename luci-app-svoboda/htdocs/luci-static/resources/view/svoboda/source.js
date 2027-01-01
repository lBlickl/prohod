"use strict";
"require form";
"require baseclass";
"require uci";
"require ui";
"require tools.widgets as widgets";
"require view.svoboda.main as main";
"require view.svoboda.devices as devices";

// The tab Servers: the sources of servers ("config source"), a row each, edited in a window.
// A source is a subscription, links of servers, an outbound JSON or a network interface.

// a source of the settings as the page staged it, or null
function sourceOf(name) {
  const found = name ? uci.get("svoboda", name) : null;
  return found && found[".type"] === "source" ? found : null;
}

// The value an option of a source has in its window now: what is being edited, else what is
// staged. Inside a window the options are those of the window's own form.
function currentValue(map, section_id, option) {
  const found = map && map.root ? map.lookupOption(option, section_id) : null;
  const value = found && found[0] ? found[0].formvalue(found[1]) : null;
  return value != null ? value : uci.get("svoboda", section_id, option);
}

// The state of the subscriptions as the router knows them, asked when the tab is drawn and
// when a window opens.
let states = [];
function refreshStates() {
  return main.ProhodShellMethods.subscriptionStatus().then((response) => {
    states =
      response.success && Array.isArray(response.data) ? response.data : [];
    return states;
  });
}

function stateOf(name) {
  return states.find((item) => item.name === name);
}

// The language of the page for dates and times: LuCI's, as the browser writes it (zh_Hans
// is zh-Hans); none when the browser does not know it, and the browser's own is used.
const language = (() => {
  const lang = String(document.documentElement.lang || "").replace(/_/g, "-");
  try {
    new Intl.DateTimeFormat(lang || undefined);
    return lang || undefined;
  } catch (e) {
    return undefined;
  }
})();

function relative(value, unit, numeric) {
  try {
    return new Intl.RelativeTimeFormat(language, {
      numeric: numeric || "always",
    }).format(value, unit);
  } catch (e) {
    return value + " " + unit;
  }
}

function calendarDays(time, base) {
  const day = (date) =>
    Date.UTC(date.getFullYear(), date.getMonth(), date.getDate());
  return Math.round((day(time) - day(base)) / 86400000);
}

// When a time of the router was or will be, short, against the clock of the router: "just
// now", "10 minutes ago (18:21)", "today at 18:31", "28 Oct, 14:39".
function when(text, now) {
  const time = new Date(text);
  if (isNaN(time)) {
    return text;
  }
  const base = now && !isNaN(new Date(now)) ? new Date(now) : new Date();
  const ahead = time - base;
  const clock = time.toLocaleTimeString(language, {
    hour: "2-digit",
    minute: "2-digit",
  });
  if (Math.abs(ahead) < 60000) {
    return _("just now");
  }
  if (Math.abs(ahead) < 3600000) {
    return relative(Math.round(ahead / 60000), "minute") + " (" + clock + ")";
  }
  const days = calendarDays(time, base);
  if (Math.abs(days) <= 1) {
    return _("%s at %s").format(relative(days, "day", "auto"), clock);
  }
  const options = {
    day: "numeric",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  };
  if (time.getFullYear() !== base.getFullYear()) {
    options.year = "numeric";
  }
  return time.toLocaleString(language, options);
}

// A time with its full date in the tooltip.
function timeOf(text, now) {
  const time = new Date(text);
  return E(
    "span",
    { title: isNaN(time) ? "" : time.toLocaleString(language) },
    [when(text, now)],
  );
}

// A line of a translated text with nodes in the places of its %s, in order: the words around
// a time stay where the translation puts them.
function lineWith(template, ...nodes) {
  const parts = template.split("%s");
  const children = [];
  parts.forEach((part, index) => {
    if (part) {
      children.push(part);
    }
    if (index < parts.length - 1 && index < nodes.length) {
      children.push(nodes[index]);
    }
  });
  return E("div", {}, children);
}

// Bytes in binary units, as the traffic of panels is counted: "37.25 GiB", "100 GiB".
function bytes(amount) {
  return "%1024.2mB"
    .format(amount || 0)
    .replace(/\.(\d*?)0+(?=\s)/, (match, digits) =>
      digits ? "." + digits : "",
    );
}

function seconds(ms) {
  return (Math.round((ms || 0) / 100) / 10).toLocaleString(language);
}

function shortDate(text) {
  const time = new Date(text);
  return isNaN(time)
    ? text
    : time.toLocaleDateString(language, { dateStyle: "medium" });
}

// The way a list came or is tried by, as words.
function wayOf(route) {
  if (route === "local") {
    return _("local file");
  }
  return route === "direct" ? _("directly") : _("through %s").format(route);
}

// Why a try of a download failed, by its code; the English text of the router for a code
// this page does not know.
function tryReason(attempt) {
  const args = attempt.args || [];
  switch (attempt.code) {
    case "timeout":
      return _("no answer in %d s").format(+args[0] || 0);
    case "connect-timeout":
      return _("no connection in %d s").format(+args[0] || 0);
    case "tls-timeout":
      return _("no secure connection in %d s").format(+args[0] || 0);
    case "plain-redirect":
      return _(
        "the provider redirects to plain HTTP, which goes directly only",
      );
    case "stalled":
      return _("the transfer stopped at %s").format(
        bytes(attempt.bytes || (+args[0] || 0) * 1024),
      );
    case "dns":
      return _("the name is not found in DNS");
    case "refused-connection":
      return _("the connection is refused");
    case "reset":
      return _("the connection is reset");
    case "tls":
      return _("the secure connection failed");
    case "cert":
      return _(
        "the certificate is not valid by the router's clock: check the clock",
      );
    case "page":
      return _("a web page instead of the list");
    case "blocked":
      return _("blocked on the way (HTTP 451)");
    case "cut":
      return _("the list broke off");
    case "status":
      return "HTTP " + args[0];
    case "canceled":
      return _("another way brought the list first");
  }
  return attempt.error || "";
}

// Why a download came to nothing, by its code, with the tries that did not bring it.
function failureText(code, args, text, attempts) {
  args = args || [];
  const said = (base) =>
    args[0] ? base + ". " + _("The provider says: %s").format(args[0]) : base;
  switch (code) {
    case "unreachable":
      // why each way failed is in the log of the router
      return _("The subscription server does not answer");
    case "status-one": {
      // the status may be that of a CDN to the address of the one way that got it
      const reasons = (attempts || [])
        .filter(
          (attempt) => attempt.code !== "canceled" && attempt.code !== "status",
        )
        .map((attempt) => wayOf(attempt.route) + ": " + tryReason(attempt));
      return _(
        "HTTP %s came by one way only (%s); the other ways did not reach the provider (%s)",
      ).format(args[0], wayOf(args[1]), reasons.join("; "));
    }
    case "page":
      return _(
        "A web page came instead of the list: it may be the address of the provider's site, not of the subscription, or a page of the ISP. If the provider gives the list only to some apps, choose one in Ask as",
      );
    // the answers to the User-Agent of the settings, a preset's or another (HTTPS only for a
    // page: over plain HTTP it may be one of the ISP)
    case "page-agent":
      return _(
        "The provider sent a web page to this User-Agent: providers show their page to browsers. In Ask as, choose an app or prohod. It may also be the address of the provider's site, not of the subscription",
      );
    case "json-agent":
      return _(
        "The provider sent JSON that is not a configuration of Xray or sing-box to this User-Agent. In Ask as, choose another app or prohod",
      );
    case "clash-agent":
      return _(
        "The provider sent a configuration of Clash (YAML) to this User-Agent that prohod could not read (invalid YAML or no proxies list). In Ask as, choose another app or prohod",
      );
    case "happ-crypt-agent":
      return _(
        "The provider sent this User-Agent only links encrypted for Happ (happ://crypt…), which only Happ reads. In Ask as, choose another app, such as INCY, or prohod",
      );
    case "refused-agent":
      return _(
        "The provider refused the address (HTTP %s): it is wrong or out of date, or the subscription is blocked, or the provider does not accept this User-Agent: in Ask as, choose another app or prohod",
      ).format(args[0]);
    case "placeholder-agent":
      return _(
        "The provider sent notes instead of servers to this User-Agent: %s. In Ask as, choose another app or prohod",
      ).format(args[0]);
    case "nolinks-agent":
      return _(
        "The answer of the provider to this User-Agent has no servers. In Ask as, choose another app or prohod",
      );
    case "request":
      // the code of the line that cannot be sent, its number, its name, its limit; a preset
      // this podkop does not know (a file written by hand) is not asked with
      if (args[0] === "preset") {
        return _(
          "Ask as has a value this prohod does not know: choose another one in the list",
        );
      }
      return _("The User-Agent or a header cannot be sent: %s").format(
        main.requestProblemLine({
          code: args[0],
          line: +args[1] || 0,
          name: args[2],
          args: args.slice(3),
        }),
      );
    case "refused":
      return _(
        "The provider refused the address (HTTP %s): it is wrong or out of date, or the subscription is blocked",
      ).format(args[0]);
    case "notfound":
      return _(
        "The provider has no subscription at this address (HTTP %s): the address is wrong, or the subscription was removed",
      ).format(args[0]);
    case "nocontent":
      return _(
        "The provider sent nothing (HTTP 204): the address is wrong, or the subscription was removed",
      );
    case "unusable":
      // a list none of whose servers this build can use is not taken in place of one with
      // servers it can use; the reason is that of its first server
      return args[1]
        ? _(
            "The new list has %s servers, and this prohod can use none of them (%s): the list before stays in use",
          ).format(args[0], args[1])
        : _(
            "The new list has %s servers, and this prohod can use none of them: the list before stays in use",
          ).format(args[0]);
    case "wait":
      return _(
        "The provider asks to wait (HTTP 429): the router tries again later",
      );
    case "server":
      return _(
        "The provider's server failed (HTTP %s): the router tries again later",
      ).format(args[0]);
    case "http":
      return _("The provider answered HTTP %s instead of the list").format(
        args[0],
      );
    case "hwid":
      return said(_("The provider did not accept this device (HWID)"));
    case "devices":
      return said(
        _(
          "The provider's limit of devices is reached: delete an old device in the provider's bot or account, then check again",
        ),
      );
    case "toobig":
      return _("The list is larger than %s MiB").format(args[0]);
    case "filtered":
      return _(
        "The filters of this subscription leave no servers in the list: check Filter mode and the regular expressions",
      );
    case "local-file":
      return _(
        "The local subscription file cannot be read: check that it exists, is a regular file and is readable",
      );
    case "empty":
      return _("The provider sent an empty list");
    case "nolinks":
      return _("The answer of the provider has no servers");
    // podkop reads a list of links and the configurations of Xray and sing-box (JSON)
    case "json":
      return _(
        "The provider sent JSON that is not a configuration of Xray or sing-box",
      );
    case "clash":
      return _(
        "The provider sent a configuration of Clash (YAML) that prohod could not read: invalid YAML or no proxies list",
      );
    case "happ-crypt":
      return _(
        "The provider sent only links encrypted for Happ (happ://crypt…), which only Happ reads. In Ask as, choose another app, such as INCY, or ask the provider for plain links",
      );
    case "placeholder":
      return _("The provider sent notes instead of servers: %s").format(
        args[0],
      );
    // a configuration whose servers would take far more than its own size (a value it shares
    // copied into every server): refused before it fills the memory and the flash of the router
    case "oversize":
      return _(
        "The servers of the provider's configuration would take much more than the configuration itself: it is not read",
      );
    case "address":
      if (text && text.indexOf("local subscription") >= 0) {
        return text;
      }
      return _(
        "An address of HTTP or HTTPS, or a local file path in /etc/prohod/ or /etc/subscriptions/, is expected",
      );
    case "noway":
      return _("There is no way to the provider to try");
    case "fault":
      return _("The download stopped on a fault of prohod: see the log");
    case "notrunning":
      return _("prohod is not running: start it to load the list");
    case "nojob":
      return _(
        "The download is lost: prohod restarted, or it ended long ago. Download the list again",
      );
    case "busy":
      return _("Two lists are being downloaded for the page: wait for them");
    case "canceled":
      return _("The download was canceled");
  }
  return text || "";
}

// A try as a line: the way, and how far it came or why it failed.
function attemptLine(attempt) {
  let progress;
  switch (attempt.phase) {
    case "connect":
      progress = _("connecting…");
      break;
    case "tls":
      progress = _("secure connection…");
      break;
    case "wait":
      progress = _("waiting for the provider: %s s").format(
        seconds(attempt.ms),
      );
      break;
    case "body":
      progress = _("%s received").format(bytes(attempt.bytes));
      break;
    case "done":
      progress = _("done in %s s").format(seconds(attempt.ms));
      break;
    default:
      progress = tryReason(attempt);
  }
  return wayOf(attempt.route) + ": " + progress;
}

// What the router knows of a subscription, a line a fact: its servers, the last check and its
// way, when its servers changed, the next check; a failure with the list kept.
// The state of a subscription in its window: the check, what the list in use came as, what it is
// asked with, then what the provider told.
function statusLines(state) {
  const lines = stateLines(state)
    .concat(state && state.changed ? formatLines(state) : [])
    .concat(requestLines(state));
  if (state && state.provider) {
    // the data of the provider is of the last check that brought a list: after a failure it
    // is marked with its time; since the start, with the time of the list kept on flash
    const stale =
      state.error || !state.checked
        ? when(state.checked || state.changed, state.now)
        : null;
    lines.push(...providerLines(state.provider, stale));
  }
  return lines;
}

// What a subscription or a list of the window is asked with besides its address: the preset of an
// app and the User-Agent sent (none for podkop's own), the names of the extra headers (the router
// never tells their values), and the lines of the settings the router leaves out.
function requestLines(info) {
  if (!info) {
    return [];
  }
  const lines = [];
  const preset = String(info.preset || "");
  if (preset && preset !== "podkop" && preset !== "custom") {
    lines.push(_("Asked as: %s").format(main.presetName(preset)));
  }
  if (info.agent) {
    lines.push(_("User-Agent: %s").format(info.agent));
  }
  if (info.headers && info.headers.length) {
    lines.push(_("Extra headers: %s").format(info.headers.join(", ")));
  }
  (info.request_problems || []).forEach((problem) => {
    lines.push(
      _("Left out of the request: %s").format(main.requestProblemLine(problem)),
    );
  });
  return lines;
}

// What a list came as, when it is not a list of links: the provider's configurations of Xray
// (their number) or of sing-box, of which only the servers are taken.
function formatLines(info) {
  switch (info && info.format) {
    case "xray":
      return [
        _(
          "Servers taken from the provider's Xray configurations (%d); their rules, DNS and balancers are not used",
        ).format(info.configs || 0),
      ];
    case "sing-box":
      return [
        _(
          "Servers taken from the provider's sing-box configuration; its rules, DNS and groups are not used",
        ),
      ];
    case "clash":
      return [
        _(
          "Servers taken from the provider's Clash/mihomo YAML; its rules, DNS and groups are not used",
        ),
      ];
    case "sip008":
      return [
        _(
          "Servers taken from the provider's SIP008 list of Shadowsocks servers",
        ),
      ];
  }
  return [];
}

// The changes saved and not applied yet, of the settings of podkop (LuCI's staged changes): a
// save puts them into the router's staging area and reads the settings back, so uci.get gives
// the values saved, not those the router runs with. None when the router does not tell them.
function stagedRecords() {
  return L.resolveDefault(
    Promise.resolve().then(() => uci.changes()),
    {},
  ).then((changes) => (changes && changes.svoboda ? changes.svoboda : []));
}

// addressPending tells whether the address of a subscription in its window is not the one
// the router runs with: edited in the window, or saved and not applied yet (staged: the records
// of stagedRecords). The router downloads the address it runs with.
function addressPending(map, name, staged) {
  const changes = uci.state && uci.state.changes && uci.state.changes.svoboda;
  const creates = uci.state && uci.state.creates && uci.state.creates.svoboda;
  if (
    (changes && changes[name] && "url" in changes[name]) ||
    (creates && creates[name])
  ) {
    return true;
  }
  if (main.stagedChange(staged, name, ["url"])) {
    return true;
  }
  return currentValue(map, name, "url") !== uci.get("svoboda", name, "url");
}

// the options of what a subscription is asked with besides its address
const REQUEST_OPTIONS = ["user_agent_preset", "user_agent", "header"];

// requestPending is addressPending for the preset, the User-Agent and the headers. The values are
// compared as the router reads them: an option never set, an empty field and an empty list are
// the same (the form gives "" and [] where uci gives none), and so are the same lines as a list
// or an option, a User-Agent without a preset and custom, and no preset and podkop.
function requestPending(map, name, staged) {
  const changes = uci.state && uci.state.changes && uci.state.changes.svoboda;
  if (
    (changes &&
      changes[name] &&
      REQUEST_OPTIONS.some((option) => option in changes[name])) ||
    main.stagedChange(staged, name, REQUEST_OPTIONS)
  ) {
    return true;
  }
  return !main.sameRequest(
    currentValue(map, name, "user_agent"),
    currentValue(map, name, "header"),
    uci.get("svoboda", name, "user_agent"),
    uci.get("svoboda", name, "header"),
    currentValue(map, name, "user_agent_preset"),
    uci.get("svoboda", name, "user_agent_preset"),
  );
}

// The list of a saved subscription downloaded now and taken as a planned download is: the
// state in the window follows the download until it ends (its attempted time is new).
function updateNow(map, name) {
  const box = document.getElementById("pdk-status-" + name);
  const show = (state, extra) => {
    if (box) {
      box.replaceChildren(block(statusLines(state).concat(extra || [])));
    }
  };
  const known = stateOf(name);
  return stagedRecords().then((staged) => {
    if (!known || addressPending(map, name, staged)) {
      show(known || null, [
        _("Save & Apply first: the router downloads the address it runs with"),
      ]);
      return;
    }
    if (requestPending(map, name, staged)) {
      show(known, [
        _(
          "Save & Apply first: the router asks with the User-Agent and headers it runs with",
        ),
      ]);
      return;
    }
    // what the download is told apart from: the states read right before the start, not those
    // of the opening of the window (a planned download may have ended since), nor those the
    // start returns (a fast provider has answered by then)
    return refreshStates()
      .catch(() => [])
      .then(() => {
        const current = stateOf(name);
        if (!current) {
          show(known, [_("The router did not answer")]);
          return;
        }
        const before = current.attempted || "";
        return main.ProhodShellMethods.subscriptionUpdateStart(name).then(
          (response) => started(response, before, current),
        );
      });
  });

  function started(response, before, current) {
    // the states come back at once; none of the subscription: the backend does not run
    const answered =
      response.success && Array.isArray(response.data) ? response.data : [];
    const fresh = answered.find((item) => item.name === name);
    if (!fresh) {
      show(current, [_("The router did not answer")]);
      return;
    }
    if (!fresh.busy && (fresh.attempted || "") !== before) {
      show(fresh);
      return;
    }
    // the click is answered at once, before the first poll
    show(Object.assign({}, fresh, { busy: true }));
    const since = Date.now();
    let silent = 0;
    return new Promise((resolve) => {
      const poll = () => {
        refreshStates()
          .catch(() => [])
          .then(() => {
            const current = stateOf(name);
            silent = current ? 0 : silent + 1;
            if (silent >= 5) {
              show(fresh, [_("The router did not answer")]);
              return resolve();
            }
            const state = current || fresh;
            if (!state.busy && (state.attempted || "") !== before) {
              show(state);
              return resolve();
            }
            // the backend gives up a download after three minutes
            if (Date.now() - since > 200000) {
              show(state, [
                _(
                  "The download takes long: the state tells what it came to once it ends",
                ),
              ]);
              return resolve();
            }
            show(state.busy ? state : Object.assign({}, state, { busy: true }));
            // a hidden tab asks less often
            setTimeout(poll, document.hidden ? 5000 : 1000);
          });
      };
      poll();
    });
  }
}

function stateLines(state) {
  if (!state) {
    return [
      _("Not downloaded yet: the router downloads the list after Save & Apply"),
    ];
  }
  const now = state.now;
  const lines = [];
  if (state.changed) {
    lines.push(
      _("Servers: %d, usable: %d").format(state.servers, state.usable),
    );
  }
  if (state.busy) {
    lines.push(_("Checking now…"));
  }
  const failed = !!state.error;
  if (failed) {
    lines.push(
      lineWith(
        _("Last check: %s, failed"),
        timeOf(state.attempted || state.next, now),
      ),
    );
    lines.push(
      failureText(
        state.error_code,
        state.error_args,
        state.error,
        state.attempts,
      ),
    );
    if (state.changed) {
      lines.push(
        lineWith(
          _("The list from %s stays in use"),
          timeOf(state.changed, now),
        ),
      );
    } else {
      lines.push(_("No list yet: the rows of this source name no server"));
    }
  } else if (state.checked) {
    const took =
      state.took_ms >= 100
        ? ", " + _("%s s").format(seconds(state.took_ms))
        : "";
    lines.push(
      lineWith(
        _("Last check: %s, %s"),
        timeOf(state.checked, now),
        wayOf(state.route) + took,
      ),
    );
  } else if (state.changed) {
    lines.push(_("Last check: none since prohod started"));
  } else {
    lines.push(_("The list is not downloaded yet"));
  }
  if (state.changed) {
    lines.push(lineWith(_("Servers changed: %s"), timeOf(state.changed, now)));
  }
  const changes = state.changes;
  if (changes) {
    lines.push(
      _(
        "What changed: renamed %d, other server under the name %d, removed %d, added %d",
      ).format(
        changes.renamed,
        changes.changed,
        changes.removed,
        changes.added,
      ),
    );
    if (changes.fields && changes.fields.length) {
      lines.push(
        _("Options that changed: %s").format(changes.fields.join(", ")),
      );
    }
  }
  if (state.next && !state.busy) {
    lines.push(
      lineWith(
        failed ? _("Next try: %s") : _("Next check: %s"),
        timeOf(state.next, now),
      ),
    );
  }
  return lines;
}

// What the provider told of a subscription: its title, the traffic, the end, the reset, its
// pages, its notice. stale: the time of the list the data came with, when it is not of a
// fresh check.
function providerLines(info, stale) {
  if (!info) {
    return [];
  }
  const lines = [E("strong", {}, [_("From the provider")])];
  if (info.title) {
    lines.push(_("Name at the provider: %s").format(info.title));
  }
  let ended = false;
  if (info.traffic) {
    const used = (info.upload || 0) + (info.download || 0);
    if (info.total) {
      const share = Math.min(100, Math.round((used / info.total) * 100));
      const usedUp = used >= info.total;
      ended = ended || usedUp;
      lines.push(
        (usedUp
          ? _("Traffic: %s of %s, used up")
          : _("Traffic: %s of %s")
        ).format(bytes(used), bytes(info.total)),
      );
      lines.push(
        E(
          "div",
          {
            class: "cbi-progressbar",
            title: "%s / %s (%d%%)".format(
              bytes(used),
              bytes(info.total),
              share,
            ),
          },
          E("div", { style: "width:%d%%".format(share) }),
        ),
      );
    } else {
      lines.push(_("Traffic: %s, no limit").format(bytes(used)));
    }
  }
  if (info.expire) {
    const end = new Date(info.expire);
    const days = calendarDays(end, new Date());
    if (end <= new Date()) {
      ended = true;
      lines.push(
        _("Expired on %s (%s)").format(
          shortDate(info.expire),
          relative(days, "day", "auto"),
        ),
      );
    } else {
      lines.push(
        _("Valid until %s (%s)").format(
          shortDate(info.expire),
          relative(days, "day", "auto"),
        ),
      );
    }
  } else if (info.traffic) {
    lines.push(_("No end date"));
  }
  if (ended) {
    lines.push(
      _("The servers may refuse connections until the subscription is renewed"),
    );
  }
  if (info.refill) {
    lines.push(_("Traffic resets %s").format(shortDate(info.refill)));
  }
  if (info.update_hours) {
    lines.push(
      _("The provider advises to update every %d h").format(info.update_hours),
    );
  }
  // a page of the provider shows its label only: the address of the subscription page is
  // often the address of the subscription itself, a secret
  const pages = [];
  if (info.support_url) {
    pages.push(
      E(
        "a",
        {
          href: info.support_url,
          target: "_blank",
          rel: "noopener noreferrer",
        },
        [_("Support")],
      ),
    );
  }
  if (info.web_page_url) {
    if (pages.length) {
      pages.push(" · ");
    }
    pages.push(
      E(
        "a",
        {
          href: info.web_page_url,
          target: "_blank",
          rel: "noopener noreferrer",
        },
        [_("Subscription page")],
      ),
    );
  }
  if (pages.length) {
    lines.push(E("div", {}, pages));
  }
  if (info.announce) {
    lines.push(
      E("div", { style: "white-space:pre-line" }, [
        _("From the provider: %s").format(info.announce),
      ]),
    );
  }
  if (stale) {
    lines.push(
      E("div", { class: "cbi-value-description" }, [
        _("(data as of %s)").format(stale),
      ]),
    );
  }
  return lines;
}

// lines as a block: a string a line of its own
function block(lines) {
  return E(
    "div",
    {},
    lines.map((line) =>
      typeof line === "string" ? E("div", {}, [line]) : line,
    ),
  );
}

// The servers of a download: a table of their names, protocols and addresses, and why one
// cannot be used.
// copyText puts text on the clipboard. The page of LuCI is mostly served over plain http,
// where the browser has no navigator.clipboard: a selected text area is copied there.
function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text).then(
      () => true,
      () => copyBySelection(text),
    );
  }
  return Promise.resolve(copyBySelection(text));
}

function copyBySelection(text) {
  const area = E("textarea", {
    style: "position:fixed;top:0;left:0;width:1px;height:1px;opacity:0",
  });
  area.value = text;
  document.body.appendChild(area);
  area.select();
  let copied = false;
  try {
    copied = document.execCommand("copy");
  } catch (err) {
    copied = false;
  }
  document.body.removeChild(area);
  return copied;
}

// the title of Copy on a link podkop made from the provider's configuration (Xray or sing-box
// JSON): it carries what the engine reads, which another app may read otherwise
function madeTitle() {
  return _(
    "The link was made by prohod from the provider's configuration: other apps may read it differently",
  );
}

// A button that copies text and says for two seconds whether it did; title: its tooltip.
function copyButton(label, text, title) {
  const attributes = {
    class: "cbi-button cbi-button-action",
    click: (ev) => {
      ev.preventDefault();
      copyText(text).then((copied) => {
        button.textContent = copied
          ? _("Copied")
          : _("Not copied: show the links and copy them by hand");
        setTimeout(() => {
          button.textContent = label;
        }, 2000);
      });
    },
  };
  if (title) {
    attributes.title = title;
  }
  const button = E("button", attributes, [label]);
  return button;
}

// The links of the list, secrets: copied, or shown on request, never in the table itself.
function linksBlock(servers) {
  const links = servers.map((server) => server.link).filter(Boolean);
  if (links.length === 0) {
    return E("div", {}, []);
  }
  const area = E("textarea", {
    class: "cbi-input-textarea",
    readonly: "readonly",
    wrap: "off",
    rows: String(Math.min(links.length, 10)),
    style: "display:none;width:100%;font-family:monospace;margin-top:.5em",
  });
  area.value = links.join("\n");
  const show = E(
    "button",
    {
      class: "cbi-button",
      click: (ev) => {
        ev.preventDefault();
        const hidden = area.style.display === "none";
        area.style.display = hidden ? "" : "none";
        show.textContent = hidden ? _("Hide links") : _("Show links");
      },
    },
    [_("Show links")],
  );
  return E("div", { style: "margin:.5em 0" }, [
    copyButton(
      _("Copy all links"),
      links.join("\n"),
      servers.some((server) => server.made && server.link) ? madeTitle() : "",
    ),
    " ",
    show,
    area,
  ]);
}

function serversTable(preview) {
  const servers = preview.servers || [];
  const usable = servers.filter((server) => !server.reason).length;
  const others = (preview.attempts || [])
    .filter((attempt) => attempt.phase === "failed")
    .map((attempt) => wayOf(attempt.route) + ": " + tryReason(attempt));
  const summary = [
    _("%d servers, %d can be used").format(servers.length, usable),
    preview.took_ms >= 100
      ? _("%s in %s s").format(wayOf(preview.route), seconds(preview.took_ms))
      : wayOf(preview.route),
  ]
    .concat(others)
    .join(" · ");
  return E("div", {}, [
    E("div", {}, [summary]),
    linksBlock(servers),
    E("table", { class: "table" }, [
      E("tr", { class: "tr table-titles" }, [
        E("th", { class: "th" }, [_("Server")]),
        E("th", { class: "th" }, [_("Protocol")]),
        E("th", { class: "th" }, [_("Address")]),
        E("th", { class: "th" }, [_("Note")]),
        E("th", { class: "th" }, [_("Link")]),
      ]),
      ...servers.map((server) =>
        E("tr", { class: "tr" }, [
          E("td", { class: "td", "data-title": _("Server") }, [
            server.name || "",
          ]),
          E("td", { class: "td", "data-title": _("Protocol") }, [
            server.scheme || "",
          ]),
          E("td", { class: "td", "data-title": _("Address") }, [
            server.address || "",
          ]),
          E("td", { class: "td", "data-title": _("Note") }, [
            [server.reason ? _("cannot be used: %s").format(server.reason) : ""]
              .concat(server.notes || [])
              .filter(Boolean)
              .join("; "),
          ]),
          E(
            "td",
            { class: "td", "data-title": _("Link") },
            server.link
              ? [
                  copyButton(
                    _("Copy"),
                    server.link,
                    server.made ? madeTitle() : "",
                  ),
                ]
              : [],
          ),
        ]),
      ),
    ]),
  ]);
}

// What a download for the window came to: the provider's data and the servers, or why not; the
// preset and the User-Agent it was asked with, what the list came as.
function previewBlock(preview) {
  const asked = requestLines({ preset: preview.preset, agent: preview.agent });
  if (preview.error) {
    return block(
      [
        failureText(
          preview.error_code,
          preview.error_args,
          preview.error,
          preview.attempts,
        ),
      ].concat(asked),
    );
  }
  return E("div", {}, [
    block(asked.concat(formatLines(preview))),
    block(providerLines(preview.provider)),
    serversTable(preview),
  ]);
}

// The list of the address of the window, saved or not, asked with the User-Agent and the
// headers of the window: downloaded by the router, not taken; a job of the router the page asks
// about every second, so a slow provider is waited for. The promise ends with the job: the
// button of LuCI waits with it.
function loadPreview(address, request, result) {
  return new Promise((resolve) => {
    let job = null;
    const cancel = E(
      "button",
      {
        class: "cbi-button cbi-button-negative",
        click: (ev) => {
          ev.preventDefault();
          if (job) {
            main.ProhodShellMethods.subscriptionLoadCancel(job);
          }
        },
      },
      [_("Cancel")],
    );
    const failed = (text) => {
      result.replaceChildren(block([text]));
      resolve();
    };
    const show = (state) => {
      if (state.state === "running") {
        result.replaceChildren(
          block([
            _("The router downloads the list… %s s").format(
              seconds(state.elapsed_ms),
            ),
            ...(state.attempts || []).map(attemptLine),
          ]),
          cancel,
        );
        return false;
      }
      result.replaceChildren(
        state.preview
          ? previewBlock(state.preview)
          : block([
              state.state === "canceled"
                ? failureText("canceled")
                : _("The router did not answer"),
            ]),
      );
      return true;
    };
    const poll = () => {
      main.ProhodShellMethods.subscriptionLoadState(job).then((response) => {
        if (!response.success || !response.data) {
          return failed(_("The router did not answer"));
        }
        if (show(response.data)) {
          return resolve();
        }
        // a hidden tab asks less often
        setTimeout(poll, document.hidden ? 5000 : 1000);
      });
    };
    result.replaceChildren(block([_("The router downloads the list…")]));
    main.ProhodShellMethods.subscriptionLoadStart(address, request).then(
      (response) => {
        if (!response.success || !response.data) {
          return failed(_("The router did not answer"));
        }
        if (show(response.data) || !response.data.id) {
          return resolve();
        }
        job = response.data.id;
        setTimeout(poll, 1000);
      },
    );
  });
}

// What a source is, for the column Type
function typeText(item) {
  switch (main.sourceKind(item)) {
    case "subscription":
      return _("Subscription");
    case "links": {
      const count = main.sourceLinks(item).length;
      return count === 1
        ? _("Server link")
        : _("Server links: %d").format(count);
    }
    case "json":
      return _("Outbound JSON");
    case "interface":
      return _("Interface");
  }
  return _("Not filled");
}

// How a source is, for the column State
function stateText(item) {
  // not shown beside what podkop left out of the source (notices.ts)
  const ready = E("div", { class: "pdk-ready" }, [_("Ready")]);
  const kind = main.sourceKind(item);
  if (!main.sourceFilled(item)) {
    return [_("Waiting for a link")];
  }
  if (kind === "subscription") {
    const state = stateOf(item[".name"]);
    if (!state) {
      return [_("Downloaded after Save & Apply")];
    }
    const lines = [
      state.changed ? _("Servers: %d").format(state.servers) : _("No list yet"),
    ];
    if (state.error) {
      lines.push(_("The last check failed"));
    }
    const info = state.provider;
    if (info) {
      const facts = [];
      if (info.traffic) {
        const used = bytes((info.upload || 0) + (info.download || 0));
        facts.push(
          info.total
            ? _("%s of %s").format(used, bytes(info.total))
            : _("%s, no limit").format(used),
        );
      }
      if (info.expire) {
        facts.push(_("until %s").format(shortDate(info.expire)));
      }
      if (facts.length) {
        lines.push(facts.join(", "));
      }
    }
    return lines;
  }
  if (kind === "links") {
    const links = main.sourceLinks(item);
    return [
      links.length === 1
        ? main.linkHost(links[0]) || ready
        : _("Servers: %d").format(links.length),
    ];
  }
  if (kind === "interface") {
    return [
      (item.interface || _("Main route")) +
        (item.routing_mark
          ? ", " + _("mark %s").format(item.routing_mark)
          : ""),
    ];
  }
  return [ready];
}

// The rules whose rows name a source, for the message when it is deleted
function rulesUsing(name) {
  const rules = new Set();
  uci.sections("svoboda", "member").forEach((row) => {
    if (row.source === name || row.via === name) {
      const rule = uci.get("svoboda", row.section);
      if (rule) {
        rules.add(String(rule.label || "").trim() || row.section);
      }
    }
  });
  return [...rules];
}

// The sources whose outbound JSON connects through the source of the name (detour)
function jsonSourcesThrough(name) {
  return uci
    .sections("svoboda", "source")
    .filter((item) => {
      try {
        const value = JSON.parse(
          String(item.outbound_json || "").replace(/^\ufeff/, ""),
        );
        return value && String(value.detour || "").trim() === name;
      } catch (e) {
        return false;
      }
    })
    .map((item) => main.sourceLabel(item));
}

// A source deleted: the rows of the rules that name it stay, marked as deleted in their rule
function sourceRemoved(name) {
  const through = jsonSourcesThrough(name);
  if (through.length) {
    ui.addNotification(
      null,
      E("p", {}, [
        _(
          "The outbound JSON of %s connects through the deleted source (detour): change its detour",
        ).format(through.join(", ")),
      ]),
      "warning",
    );
  }
  const used = rulesUsing(name);
  if (used.length) {
    ui.addNotification(
      null,
      E("p", {}, [
        _(
          "The deleted source was used by the rules: %s. Their rows show it as deleted: choose another source there",
        ).format(used.join(", ")),
      ]),
      "warning",
    );
  }
}

// A source a rule names that is not filled yet (src1 of a fresh install): Add opens it
function sourceWaiting() {
  const named = new Set(
    uci.sections("svoboda", "member").map((row) => row.source),
  );
  const waiting = uci
    .sections("svoboda", "source")
    .find((item) => named.has(item[".name"]) && !main.sourceFilled(item));
  return waiting ? waiting[".name"] : null;
}

// The options that hold the values of one type are kept when the type is "detect": the text
// pasted decides then (option _paste), and it writes them itself.
function keptWhilePasting(option) {
  option.remove = function (section_id) {
    if (currentValue(this.map, section_id, "type") === "auto") {
      return;
    }
    return uci.unset("svoboda", section_id, this.option);
  };
}

// The items a list of the window has already: LuCI checks only the text being typed into it, and
// the value of the list (formvalue) holds that text too once it is valid, so a check of the
// typed text against the others takes them from the items themselves.
function listItems(option, section_id) {
  const widget = option.getUIElement(section_id);
  const node = widget && widget.node;
  return node
    ? Array.from(node.querySelectorAll('.item > input[type="hidden"]')).map(
        (input) => input.value,
      )
    : [];
}

// the options a pasted text replaces
const VALUE_OPTIONS = [
  "url",
  "update_interval",
  "user_agent_preset",
  "user_agent",
  "header",
  "link",
  "udp_over_tcp",
  "outbound_json",
  "interface",
  "routing_mark",
  "domain_resolver_enabled",
  "domain_resolver_dns_type",
  "domain_resolver_dns_server",
];

function createSourceContent(section) {
  // Tunnels live on their own tab (Tunnels), which filters type 'tunnel'.
  const previousFilter = section.filter;
  section.filter = function (section_id) {
    return (
      uci.get("svoboda", section_id, "type") !== "tunnel" &&
      (previousFilter ? previousFilter.call(this, section_id) : true)
    );
  };
  // LuCI makes a text of the title (stripTags) and writes that as HTML: two rounds of reading, so the
  // name is escaped twice. It may be a stranger's, the one of a pasted link or an outbound JSON: once
  // read, "&lt;img onerror=...&gt;" ran in the session of the administrator.
  section.modaltitle = function (section_id) {
    const item = sourceOf(section_id);
    const name = item ? main.sourceLabel(item) : section_id;
    return _("Servers") + " » " + "%h".format("%h".format(name));
  };
  // the states of the subscriptions are asked anew whenever the list is drawn
  section.load = function () {
    return Promise.all([
      refreshStates().catch(() => []),
      form.GridSection.prototype.load.apply(this, arguments),
    ]).then((results) => results[1]);
  };
  section.renderSectionPlaceholder = function () {
    return E("em", {}, [
      _("Nothing yet: press Add and paste a subscription or a link"),
    ]);
  };

  // the columns of the list
  let o = section.option(form.DummyValue, "_name", _("Name"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const item = sourceOf(section_id);
    return E("strong", {}, [item ? main.sourceLabel(item) : section_id]);
  };

  o = section.option(form.DummyValue, "_type", _("Type"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    return E("span", {}, [typeText(sourceOf(section_id) || {})]);
  };

  o = section.option(form.DummyValue, "_state", _("State"));
  o.modalonly = false;
  o.textvalue = function (section_id) {
    const item = sourceOf(section_id);
    return block(item ? stateText(item) : []);
  };

  // the window
  o = section.option(
    form.ListValue,
    "type",
    _("Type"),
    _("Detect: the type follows the pasted text"),
  );
  o.modalonly = true;
  o.value("auto", _("Detect from the pasted text"));
  o.value("subscription", _("Subscription"));
  o.value("links", _("Server links"));
  o.value("json", _("Outbound JSON"));
  o.value("interface", _("Interface"));
  o.rmempty = false;
  o.load = function (section_id) {
    const type = uci.get("svoboda", section_id, "type");
    return main.SOURCE_KINDS.includes(type) ? type : "auto";
  };
  o.write = function (section_id, value) {
    if (value === "auto") {
      return uci.unset("svoboda", section_id, "type");
    }
    return uci.set("svoboda", section_id, "type", value);
  };

  // the pasted text: its type is recognized, and it goes to the field of that type
  o = section.option(
    form.TextValue,
    "_paste",
    _("Link or subscription"),
    _(
      "A subscription address, links of servers (one per line) or an outbound JSON",
    ),
  );
  o.modalonly = true;
  o.depends("type", "auto");
  o.rows = 4;
  o.wrap = "soft";
  o.placeholder = "https://…  vless://…  hy2://…  {…}";
  o.load = function () {
    return "";
  };
  o.validate = function (section_id, value) {
    const found = main.detectPasted(value);
    if (found.kind === "error") {
      return found.note ? found.title + ": " + found.note : found.title;
    }
    return true;
  };
  // A text pasted is recognized at once: the type and its field are filled, so the options of
  // that type show before Save. A text typed is left as it is until Save (written below): the
  // window must not change under the pointer that leaves the field for the button Save.
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const node = form.TextValue.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
    const area = node.querySelector ? node.querySelector("textarea") : null;
    if (area) {
      area.addEventListener("paste", () =>
        setTimeout(() => this.recognize(section_id), 0),
      );
    }
    return node;
  };
  o.recognize = function (section_id) {
    const found = main.detectPasted(this.formvalue(section_id));
    if (!["subscription", "links", "json"].includes(found.kind)) {
      return;
    }
    const map = this.map;
    const widget = (option) => {
      const located =
        map && map.root ? map.lookupOption(option, section_id) : null;
      return located ? located[0].getUIElement(located[1]) : null;
    };
    const fields = {
      subscription: "url",
      links: "link",
      json: "outbound_json",
    };
    const values = {
      subscription: found.url,
      links: found.links,
      json: found.json,
    };
    const target = widget(fields[found.kind]);
    const type = widget("type");
    const pasted = this.getUIElement(section_id);
    if (!target || !type || !pasted) {
      return;
    }
    target.setValue(values[found.kind]);
    type.setValue(found.kind);
    pasted.setValue("");
    map.checkDepends();
    // LuCI tells no change of a value set here
    if (main.askRouter) {
      main.askRouter(map);
    }
    const frame = map.findElement("id", "cbi-svoboda-" + section_id + "-type");
    const note = frame ? frame.querySelector(".cbi-value-description") : null;
    if (note) {
      note.textContent = _("Recognized: %s").format(
        [found.title, found.note].filter(Boolean).join(". "),
      );
    }
  };
  // a text that was not moved to its field is written here at Save
  o.write = function (section_id, value) {
    const found = main.detectPasted(value);
    VALUE_OPTIONS.forEach((option) => uci.unset("svoboda", section_id, option));
    switch (found.kind) {
      case "subscription":
        uci.set("svoboda", section_id, "type", "subscription");
        uci.set("svoboda", section_id, "url", found.url);
        break;
      case "links":
        uci.set("svoboda", section_id, "type", "links");
        uci.set("svoboda", section_id, "link", found.links);
        break;
      case "json":
        uci.set("svoboda", section_id, "type", "json");
        uci.set("svoboda", section_id, "outbound_json", found.json);
        break;
    }
  };
  // "detect" with nothing pasted empties the source
  o.remove = function (section_id) {
    if (currentValue(this.map, section_id, "type") !== "auto") {
      return;
    }
    uci.unset("svoboda", section_id, "type");
    VALUE_OPTIONS.forEach((option) => uci.unset("svoboda", section_id, option));
  };

  // subscription
  o = section.option(
    form.Value,
    "url",
    _("Subscription address or local file"),
    _(
      "The http(s) address your provider gave for apps (it is a secret: prohod masks it), or a path to a file on the router inside /etc/prohod/ or /etc/subscriptions/ (links, Clash YAML, sing-box/Xray JSON or SIP008). A local file is re-read within about 15 seconds after its size or modification time changes; if a read fails, the last good list stays in use",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rmempty = false;
  // LuCI would refuse an empty address as "Expecting: non-empty value": validate tells why
  o.optional = true;
  o.validate = function (section_id, value) {
    if (!value) {
      return _("The address is not set");
    }
    const unwrapped = main.unwrapSubscription(value);
    const text = unwrapped ? unwrapped.url : value.trim();
    if (text.startsWith("/")) {
      if (main.validateSubscriptionPath) {
        const validation = main.validateSubscriptionPath(text);
        return validation.valid ? true : validation.message;
      }
      if (
        (text.indexOf("/etc/prohod/") === 0 ||
          text.indexOf("/etc/subscriptions/") === 0) &&
        !/[\x00\n\r]/.test(text) &&
        !text.includes("/../") &&
        !text.includes("//")
      ) {
        return true;
      }
      return _(
        "A local subscription file must be a clean path inside /etc/prohod/ or /etc/subscriptions/",
      );
    }
    try {
      const address = new URL(text);
      if (
        (address.protocol !== "https:" && address.protocol !== "http:") ||
        !address.hostname
      ) {
        return _("An address of HTTP or HTTPS is expected");
      }
    } catch (e) {
      return _("An address of HTTP or HTTPS is expected");
    }
    return true;
  };
  // the link of an app that adds the subscription (happ://add/…) is kept as its address
  o.write = function (section_id, value) {
    const unwrapped = main.unwrapSubscription(value);
    return uci.set(
      "svoboda",
      section_id,
      "url",
      unwrapped ? unwrapped.url : value.trim(),
    );
  };
  keptWhilePasting(o);

  o = section.option(
    form.ListValue,
    "update_interval",
    _("Update interval"),
    _("Automatically: as the provider advises, otherwise once a day"),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.default = "auto";
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    this.value("auto", _("Automatically"));
    this.value("20m", _("Every 20 minutes"));
    this.value("1h", _("Every hour"));
    this.value("3h", _("Every 3 hours"));
    this.value("6h", _("Every 6 hours"));
    this.value("9h", _("Every 9 hours"));
    this.value("12h", _("Every 12 hours"));
    this.value("1d", _("Every day"));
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

  // what the subscription is asked with besides its address; the router's own identifier
  // (HWID) and device headers go whatever these say. The preset (user_agent_preset) names an app
  // whose User-Agent the router sends; custom sends the User-Agent typed (user_agent). Written:
  // prohod unsets both, a preset unsets the User-Agent, custom sets both. A User-Agent without a
  // preset (a file written by hand) shows as custom.
  o = section.option(
    form.ListValue,
    "user_agent_preset",
    _("Ask as"),
    _(
      "Some providers give the servers only to the apps they name. If the list is empty or a web page comes instead, choose another app and press “Download the list”. prohod takes the servers only: not the provider's rules, DNS or groups, and a server behind another one is connected to directly. The router takes a place of its own among the devices of the subscription",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.default = "prohod";
  o.load = function (section_id) {
    return main.agentPreset(
      uci.get("svoboda", section_id, "user_agent_preset"),
      uci.get("svoboda", section_id, "user_agent"),
    );
  };
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    this.keylist = [];
    this.vallist = [];
    main.AGENT_PRESETS.forEach((preset) => {
      this.value(preset, main.presetName(preset));
    });
    // a preset set by hand that the page does not know stays shown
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
  o.write = function (section_id, value) {
    if (value === "prohod" || value === "podkop") {
      uci.unset("svoboda", section_id, "user_agent_preset");
      uci.unset("svoboda", section_id, "user_agent");
      return;
    }
    uci.set("svoboda", section_id, "user_agent_preset", value);
    // the User-Agent of custom is written by its own field
    if (value !== "custom") {
      uci.unset("svoboda", section_id, "user_agent");
    }
  };
  keptWhilePasting(o);

  o = section.option(
    form.Value,
    "user_agent",
    _("User-Agent"),
    _(
      "The User-Agent of another app, as the provider names it: often the name alone is enough, without a version. It is the name of an app, not a secret: the global check shows it",
    ),
  );
  o.modalonly = true;
  o.depends({ type: "subscription", user_agent_preset: "custom" });
  // an empty field is not refused by LuCI (rmempty): validate tells that custom needs one
  o.rmempty = true;
  o.placeholder = "v2rayNG";
  o.validate = function (section_id, value) {
    if (!String(value || "").trim()) {
      return currentValue(this.map, section_id, "user_agent_preset") ===
        "custom"
        ? _("Type the User-Agent, or choose prohod in Ask as")
        : true;
    }
    const validation = main.validateUserAgent(value);
    return validation.valid ? true : validation.message;
  };
  o.write = function (section_id, value) {
    const text = String(value || "").trim();
    return text
      ? uci.set("svoboda", section_id, "user_agent", text)
      : uci.unset("svoboda", section_id, "user_agent");
  };
  keptWhilePasting(o);

  o = section.option(
    form.DynamicList,
    "header",
    _("Extra headers"),
    _(
      "Only if the provider asks for them: one a line, as Name: value. Put the provider's key here, not in User-Agent: the global check hides it here, and it goes only to the host of the subscription address. The device identifier (HWID), the client's address and the connection's own headers cannot be set",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.placeholder = "Authorization: Bearer …";
  // a single "option header" (set by hand) is one line, as the backend reads it: LuCI's list
  // would split it at white space, show its words as lines and write them so at Save
  o.load = function (section_id) {
    return Promise.resolve(
      form.DynamicList.prototype.load.call(this, section_id),
    ).then((value) => (value == null ? value : main.headerLines(value)));
  };
  o.validate = function (section_id, value) {
    if (!value || !String(value).trim()) {
      return true;
    }
    const validation = main.validateRequestHeader(
      value,
      listItems(this, section_id),
    );
    return validation.valid ? true : validation.message;
  };
  keptWhilePasting(o);

  o = section.option(
    form.DummyValue,
    "_status",
    _("State"),
    _(
      "Servers changed: when a check last found other servers or names. A new order alone does not count. The router takes the new servers without a restart",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rawhtml = true;
  // asked anew when a window opens (its form has a parent); the list asks for every source
  o.load = function () {
    return this.map.parent
      ? refreshStates().catch(() => states)
      : Promise.resolve();
  };
  o.cfgvalue = function (section_id) {
    if (arguments.length > 1) {
      return null;
    }
    return E("div", { id: "pdk-status-" + section_id }, [
      block(statusLines(stateOf(section_id))),
    ]);
  };
  o.parse = function () {
    return Promise.resolve();
  };

  // the list of the saved address downloaded now, not waiting for its time
  o = section.option(
    form.Button,
    "_update",
    _("Update now"),
    _("Download the list now. If that fails, the list in use stays"),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.inputtitle = _("Update now");
  o.inputstyle = "action";
  o.onclick = function (ev, section_id) {
    return updateNow(this.map, section_id);
  };

  o = section.option(
    form.Button,
    "_load",
    _("Servers"),
    _(
      "The router downloads the list of the address above to show it here, first directly, then through the working servers. It is taken after Save & Apply",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  // not "Load": luci-base translates that word as the load of the processor, and its catalog wins (chat 1812908)
  o.inputtitle = _("Download the list");
  o.inputstyle = "action";
  o.onclick = function (ev, section_id) {
    const result = document.getElementById("pdk-preview-" + section_id);
    if (!result) {
      return;
    }
    const value = String(
      currentValue(this.map, section_id, "url") || "",
    ).trim();
    const unwrapped = main.unwrapSubscription(value);
    const address = unwrapped ? unwrapped.url : value;
    if (!address) {
      result.replaceChildren(block([_("The address is not set")]));
      return;
    }
    // the preset, the User-Agent of custom and the headers of the window, saved or not: the
    // router refuses a request it cannot send, and the window says which line before it asks
    const preset = currentValue(this.map, section_id, "user_agent_preset");
    const agent = main.customAgent(
      preset,
      currentValue(this.map, section_id, "user_agent"),
    );
    const headers = currentValue(this.map, section_id, "header");
    if (preset === "custom" && !agent) {
      result.replaceChildren(
        block([_("Type the User-Agent, or choose prohod in Ask as")]),
      );
      return;
    }
    const problem = main.requestProblem(agent, headers);
    if (problem) {
      result.replaceChildren(
        block([
          _("The User-Agent or a header cannot be sent: %s").format(problem),
        ]),
      );
      return;
    }
    return loadPreview(
      address,
      main.listRequest(agent, headers, preset),
      result,
    );
  };

  o = section.option(form.DummyValue, "_preview");
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rawhtml = true;
  o.cfgvalue = function (section_id) {
    if (arguments.length > 1) {
      return null;
    }
    return E("div", { id: "pdk-preview-" + section_id }, []);
  };
  o.parse = function () {
    return Promise.resolve();
  };

  // subscription filters, rename and overrides: shown for every subscription (local file or
  // URL) and never hidden by another option of the form, so a Save never drops them through
  // a hidden-field depends (the pattern of this modal's other type-bound options)
  const countOther = (option, section_id, value) =>
    (option.getUIElement ? listItems(option, section_id) : []).filter(
      (item) => item !== value,
    ).length;
  const checkBasicRegex = (pattern) => {
    if (String(pattern || "").length > 512) {
      return _("A regular expression can be at most 512 bytes");
    }
    try {
      new RegExp(pattern);
      return true;
    } catch (e) {
      return _("The regular expression cannot be read: %s").format(e.message);
    }
  };

  o = section.option(
    form.ListValue,
    "filter_mode",
    _("Filter mode"),
    _(
      "All: keep every server (no regular-expression filter). Include: keep only names matching one of Include regex. Exclude: drop names matching any of Exclude regex. Regular expressions use Go RE2 syntax",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.value("all", _("All servers (no regex filter)"));
  o.value("include", _("Include: names matching Include regex"));
  o.value("exclude", _("Exclude: names matching Exclude regex"));
  o.default = "all";
  o.rmempty = true;
  keptWhilePasting(o);

  o = section.option(
    form.DynamicList,
    "include_regex",
    _("Include regex"),
    _(
      "RE2 patterns matched against the server name, one per line (at most 16, 512 bytes each): used in Include mode. Empty matches every name",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.placeholder = "NL|Netherlands";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (!value) {
      return true;
    }
    if (countOther(this, section_id, value) >= 16) {
      return _("At most 16 include patterns");
    }
    const result = checkBasicRegex(value);
    return result;
  };
  keptWhilePasting(o);

  o = section.option(
    form.DynamicList,
    "exclude_regex",
    _("Exclude regex"),
    _(
      "RE2 patterns, one per line (at most 16, 512 bytes each): a name matching any of them is dropped in Exclude mode",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.placeholder = "Test|Trial";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (!value) {
      return true;
    }
    if (countOther(this, section_id, value) >= 16) {
      return _("At most 16 exclude patterns");
    }
    return checkBasicRegex(value);
  };
  keptWhilePasting(o);

  o = section.option(
    form.DynamicList,
    "exclude_protocols",
    _("Exclude protocols"),
    _(
      "Outbound types never taken from this subscription, e.g. hysteria2 or vmess. Applied before the name filters above and before the filters of a rule",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.placeholder = "hysteria2";
  o.rmempty = true;
  main.OFFERED_PROTOCOLS.concat([
    "vmess",
    "hysteria",
    "anytls",
    "naive",
    "mieru",
    "trusttunnel",
  ]).forEach((name) => {
    if (!o.vallist || !o.vallist.includes(name)) {
      o.value(name, main.protocolLabel ? main.protocolLabel(name) : name);
    }
  });
  o.validate = function (section_id, value) {
    if (!value || !String(value).trim()) {
      return true;
    }
    if (countOther(this, section_id, value) >= 64) {
      return _("At most 64 protocol names");
    }
    return true;
  };
  keptWhilePasting(o);

  o = section.option(
    form.Value,
    "override_prefix",
    _("Name prefix"),
    _(
      "Text put in front of each server name after rename. Prefix and suffix together at most 128 characters",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rmempty = true;
  o.validate = function (section_id, value) {
    const prefix = String(value || "");
    const suffix = String(
      currentValue(this.map, section_id, "override_suffix") || "",
    );
    if (/[\r\n]/.test(prefix + suffix)) {
      return _("Prefix and suffix must not contain line breaks");
    }
    return prefix.length + suffix.length > 128
      ? _("Prefix and suffix together are longer than 128 characters")
      : true;
  };
  keptWhilePasting(o);

  o = section.option(
    form.Value,
    "override_suffix",
    _("Name suffix"),
    _(
      "Text put after each server name after rename. Rule name filters (Name contains) match the final name after rename, prefix and suffix",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rmempty = true;
  o.validate = function (section_id, value) {
    const suffix = String(value || "");
    const prefix = String(
      currentValue(this.map, section_id, "override_prefix") || "",
    );
    if (/[\r\n]/.test(prefix + suffix)) {
      return _("Prefix and suffix must not contain line breaks");
    }
    return prefix.length + suffix.length > 128
      ? _("Prefix and suffix together are longer than 128 characters")
      : true;
  };
  keptWhilePasting(o);

  o = section.option(
    form.DynamicList,
    "override_rename",
    _("Rename servers"),
    _(
      "Rules pattern => replacement, one per line (at most 32). Pattern is an RE2 regular expression; replacement uses Go expansion ($1 for group 1, $$ for a literal $). Rules run in order before prefix and suffix",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.placeholder = ".* => Plain";
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (!value) {
      return true;
    }
    if (countOther(this, section_id, value) >= 32) {
      return _("At most 32 rename rules");
    }
    const text = String(value);
    const at = text.indexOf("=>");
    if (at < 0) {
      return _("A rename rule is expected as pattern => replacement");
    }
    const pattern = text.slice(0, at).trim();
    return pattern
      ? checkBasicRegex(pattern)
      : _("The rename pattern is empty");
  };
  keptWhilePasting(o);

  o = section.option(
    form.TextValue,
    "override_patch",
    _("Override patch (JSON)"),
    _(
      "A JSON object deep-merged into each outbound after filters: nested objects merge, null deletes a key, values and arrays replace. Top-level type and detour keys are not allowed. Patched servers are checked by the router's sing-box and broken ones are skipped",
    ),
  );
  o.modalonly = true;
  o.depends("type", "subscription");
  o.rows = 4;
  o.rmempty = true;
  o.validate = function (section_id, value) {
    if (!value || !String(value).trim()) {
      return true;
    }
    let obj = null;
    try {
      obj = JSON.parse(value);
    } catch (e) {
      return _("Override patch is not valid JSON: %s").format(e.message);
    }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      return _("Override patch must be a JSON object");
    }
    if (Object.prototype.hasOwnProperty.call(obj, "type")) {
      return _("Override patch must not contain the top-level key type");
    }
    if (Object.prototype.hasOwnProperty.call(obj, "detour")) {
      return _("Override patch must not contain the top-level key detour");
    }
    return true;
  };
  keptWhilePasting(o);

  // servers excluded from the source altogether: a list of whole names, hosts or
  // host:port values (a name may contain spaces). Kept for every type, not only
  // subscriptions, and never touched by pasted text (not in VALUE_OPTIONS).
  o = section.option(
    form.DynamicList,
    "exclude_servers",
    _("Server exclusions"),
    _(
      "Servers excluded from this source are removed from its server list and are never used by Prohod: not connected and not checked. Choose servers below or enter a name, host, or host:port.",
    ),
  );
  o.modalonly = true;
  o.rmempty = true;
  o.retain = true;
  o.placeholder = "Server name or 1.2.3.4:443";
  o.validate = function (section_id, value) {
    if (value == null || String(value).trim() === "") {
      return true;
    }
    const text = String(value).trim();
    if (text.length > 300 || /[\r\n]/.test(text)) {
      return _(
        "An excluded server must be a single line of at most 300 characters",
      );
    }
    const current =
      typeof this.formvalue === "function" ? this.formvalue(section_id) : null;
    const others = Array.isArray(current)
      ? current
          .map((item) => String(item).trim())
          .filter((item) => item && item !== text)
      : listItems(this, section_id).filter((item) => item !== value);
    if (others.length >= 200) {
      return _("At most 200 excluded servers");
    }
    return true;
  };
  o.write = function (section_id, value) {
    const raw = Array.isArray(value) ? value : value == null ? [] : [value];
    const items = Array.from(
      new Set(
        raw
          .map((item) => String(item == null ? "" : item).trim())
          .filter(Boolean),
      ),
    );
    if (!items.length) {
      return uci.unset("svoboda", section_id, "exclude_servers");
    }
    return uci.set("svoboda", section_id, "exclude_servers", items);
  };
  keptWhilePasting(o);

  const currentExcluded = (map, section_id) => {
    const found =
      map && map.root ? map.lookupOption("exclude_servers", section_id) : null;
    const option = found && found[0] ? found[0] : null;
    const widget =
      option && typeof option.getUIElement === "function"
        ? option.getUIElement(found[1])
        : null;
    const value =
      widget && typeof widget.getValue === "function"
        ? widget.getValue()
        : option
          ? option.formvalue(found[1])
          : null;
    const raw =
      value != null ? value : uci.get("svoboda", section_id, "exclude_servers");
    const list = Array.isArray(raw)
      ? raw
      : raw == null || raw === ""
        ? []
        : [raw];
    return list
      .map((item) => String(item == null ? "" : item).trim())
      .filter(Boolean);
  };

  const setExcludedServers = (map, section_id, list) => {
    const found =
      map && map.root ? map.lookupOption("exclude_servers", section_id) : null;
    const option = found && found[0] ? found[0] : null;
    const widget =
      option && typeof option.getUIElement === "function"
        ? option.getUIElement(found[1])
        : null;
    if (widget && typeof widget.setValue === "function") {
      widget.setValue(list);
      if (typeof option.triggerValidation === "function") {
        option.triggerValidation(found[1]);
      }
    } else if (option) {
      option.window[section_id] = list;
    }
  };

  const remoteServers = {};

  o = section.option(form.DummyValue, "_exclude_servers_picker");
  o.modalonly = true;
  o.cfgvalue = function (section_id) {
    if (arguments.length > 1) {
      return null;
    }
    const map = this.map;
    const root = E("div", { id: "prohod-exclude-picker-" + section_id });
    const state = remoteServers[section_id] || {
      names: [],
      loaded: false,
      loading: false,
      requested: false,
    };
    remoteServers[section_id] = state;

    const localEntries = () => {
      const raw = currentValue(map, section_id, "link");
      const seen = {};
      const entries = [];
      main.sourceLinks({ link: raw }).forEach((link) => {
        const name = main.linkName(link);
        const value = name || main.linkHost(link);
        if (value && !seen[value]) {
          seen[value] = true;
          entries.push({ label: name || value, value });
        }
      });
      return entries;
    };

    const draw = () => {
      const excluded = currentExcluded(map, section_id);
      const isSame = (a, b) =>
        String(a).toLowerCase() === String(b).toLowerCase();
      const type = currentValue(map, section_id, "type");
      const local = type === "links" || !state.loaded ? localEntries() : [];
      const remote = state.names.map((name) => ({ label: name, value: name }));
      const pool = local.length || type === "links" ? local : remote;
      const available = pool.filter(
        (entry) => !excluded.some((item) => isSame(item, entry.value)),
      );

      const button = (label, onClick) => {
        const node = E(
          "button",
          {
            type: "button",
            class: "cbi-button",
            style: "margin-left: .5rem;",
          },
          [label],
        );
        node.addEventListener("click", (ev) => {
          if (ev && typeof ev.preventDefault === "function") {
            ev.preventDefault();
          }
          onClick();
        });
        return node;
      };
      const row = (label, buttonNode) =>
        E("div", { style: "margin: .2rem 0;" }, [
          E("span", {}, [label]),
          buttonNode,
        ]);

      const children = [
        E("div", { style: "margin-bottom: .5rem;" }, [
          button(_("Load server list"), () => {
            loadServers();
          }),
        ]),
        E("div", {}, [
          E("strong", {}, [
            _("Available in this source: click Exclude to remove a server"),
          ]),
        ]),
      ];
      if (available.length) {
        available.forEach((entry) => {
          children.push(
            row(
              entry.label,
              button(_("Exclude"), () => {
                const next = currentExcluded(map, section_id);
                if (!next.some((item) => isSame(item, entry.value))) {
                  next.push(entry.value);
                }
                setExcludedServers(map, section_id, next);
                draw();
              }),
            ),
          );
        });
      } else if (state.loading && !pool.length) {
        children.push(
          E("p", { class: "cbi-value-description" }, [
            _("Loading the server list…"),
          ]),
        );
      } else if (!pool.length) {
        children.push(
          E("p", { class: "cbi-value-description" }, [
            _(
              "The server list is not loaded yet: press Load server list to fetch or read it from the router cache.",
            ),
          ]),
        );
      }

      children.push(
        E("div", { style: "margin-top: .5rem;" }, [
          E("strong", {}, [
            _("Excluded servers: click Restore to bring a server back"),
          ]),
        ]),
      );
      excluded.forEach((item) => {
        children.push(
          row(
            item,
            button(_("Restore"), () => {
              const next = currentExcluded(map, section_id).filter(
                (value) => !isSame(value, item),
              );
              setExcludedServers(map, section_id, next);
              draw();
            }),
          ),
        );
      });
      root.replaceChildren(...children);
    };

    const loadServers = () => {
      if (state.loading) {
        return Promise.resolve();
      }
      const methods = main.ProhodShellMethods;
      if (!methods || typeof methods.groupCheck !== "function") {
        state.loaded = true;
        draw();
        return Promise.resolve();
      }
      state.loading = true;
      state.requested = true;
      draw();
      const item = sourceOf(section_id) || {};
      const url = String(
        currentValue(map, section_id, "url") || item.url || "",
      ).trim();
      const unwrapped = url ? main.unwrapSubscription(url) : null;
      const address = unwrapped ? unwrapped.url : url;
      const preset = currentValue(map, section_id, "user_agent_preset");
      const agent = main.customAgent(
        preset,
        currentValue(map, section_id, "user_agent"),
      );
      const headers = currentValue(map, section_id, "header");
      const done = () => {
        state.loading = false;
        draw();
      };
      return Promise.resolve(
        methods.groupCheck({
          subscriptions: [section_id],
          include: [],
          exclude: [],
          protocols: [],
          addresses: { [section_id]: address },
          requests: {
            [section_id]: main.listRequest(agent, headers, preset),
          },
        }),
      ).then(
        (response) => {
          const preview = response && response.success ? response.data : null;
          state.names =
            preview && Array.isArray(preview.chosen)
              ? preview.chosen
                  .map((name) => String(name == null ? "" : name).trim())
                  .filter(Boolean)
              : [];
          state.loaded = true;
          done();
        },
        () => {
          state.loaded = true;
          done();
        },
      );
    };

    draw();
    const type = currentValue(map, section_id, "type");
    if (type !== "links" && !state.requested) {
      loadServers().catch(() => undefined);
    }
    return root;
  };
  o.parse = function () {
    return Promise.resolve();
  };

  // links
  o = section.option(
    form.DynamicList,
    "link",
    _("Server links"),
    _(
      "Share links: vless, ss, trojan, socks, http(s), hysteria2, tuic, tt, mierus, and vmess, anytls, hysteria, naive, mieru where the engine has them",
    ),
  );
  o.modalonly = true;
  o.depends("type", "links");
  o.placeholder = "vless://…";
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const other = main.noServerLink ? main.noServerLink(value) : "";
    if (other) {
      return other;
    }
    const validation = main.validateProxyUrl(value);
    return validation.valid ? true : validation.message;
  };
  keptWhilePasting(o);

  o = section.option(
    form.Flag,
    "udp_over_tcp",
    _("UDP over TCP"),
    _("Applicable for SOCKS and Shadowsocks proxy"),
  );
  o.modalonly = true;
  o.depends("type", "links");
  o.default = "0";

  // outbound JSON
  o = section.option(
    form.TextValue,
    "outbound_json",
    _("Outbound Configuration"),
  );
  o.modalonly = true;
  o.depends("type", "json");
  o.rows = 10;
  o.validate = function (section_id, value) {
    if (!value || value.length === 0) {
      return true;
    }
    const found = main.detectPasted(value);
    if (found.kind === "json") {
      return true;
    }
    if (found.kind === "error") {
      return found.note ? found.title + ": " + found.note : found.title;
    }
    return _('An outbound of sing-box is expected: {"type": "vless", …}');
  };
  keptWhilePasting(o);

  // interface
  o = section.option(
    widgets.DeviceSelect,
    "interface",
    _("Network Interface"),
    _(
      "A tunnel, a modem or a second WAN. A tunnel that is not up now is not in the list: type its name. Empty: the main route",
    ),
  );
  o.modalonly = true;
  o.depends("type", "interface");
  devices.forRole(o, "out");

  o = section.option(
    form.Value,
    "routing_mark",
    _("Routing mark"),
    _(
      "The mark of the connections for pbr or the router's own routing rules (not the bits of mwan3, 0x3F00, nor those of prohod). Empty: no mark",
    ),
  );
  o.modalonly = true;
  o.depends("type", "interface");
  o.placeholder = "0x10000";
  o.validate = function (section_id, value) {
    return main.validateRoutingMark(value) || true;
  };

  o = section.option(
    form.Flag,
    "domain_resolver_enabled",
    _("Domain Resolver"),
    _(
      "The real IP of a site is resolved by a DNS server reached through this interface",
    ),
  );
  o.modalonly = true;
  o.depends("type", "interface");
  o.default = "0";

  o = section.option(
    form.ListValue,
    "domain_resolver_dns_type",
    _("DNS Protocol Type"),
  );
  o.modalonly = true;
  o.value("udp", _("UDP (Unprotected DNS)"));
  o.value("dot", _("DNS over TLS (DoT)"));
  o.value("doh", _("DNS over HTTPS (DoH)"));
  o.default = "udp";
  o.depends("domain_resolver_enabled", "1");

  o = section.option(form.Value, "domain_resolver_dns_server", _("DNS Server"));
  o.modalonly = true;
  Object.entries(main.DNS_SERVER_OPTIONS).forEach(([key, label]) => {
    o.value(key, _(label));
  });
  o.default = "1.1.1.1";
  o.rmempty = false;
  o.depends("domain_resolver_enabled", "1");
  o.validate = function (section_id, value) {
    const validation = main.validateDNS(value);
    return validation.valid ? true : validation.message;
  };

  // kept off the downloads of the lists and the subscriptions
  o = section.option(
    form.Flag,
    "skip_downloads",
    _("Do not use for downloading lists and subscriptions"),
    _(
      "Mark a source that should not carry them: a subscription with little traffic, a test one kept as the last reserve, a tunnel to a closed network, a local helper. prohod downloads directly first, then through the servers of the rules, those that brought a list before first",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = true;

  // the hello cut of every server of the source: for a subscription whose links cannot be edited
  o = section.option(
    form.Flag,
    "hello_cut",
    _("Cut the TLS hello of its servers"),
    _(
      "Turn on when “Check server” says of these servers that cutting the hello helps: some networks drop the start of a TLS connection unless it comes in small pieces. Acts only on servers with TLS over TCP reached directly. A finalmask of the server's own and a treatment set on the dashboard stay",
    ),
  );
  o.modalonly = true;
  o.default = "0";
  o.rmempty = true;
  o.depends("type", "subscription");
  o.depends("type", "links");
  o.depends("type", "json");

  // the name it is shown by
  o = section.option(
    form.Value,
    "label",
    _("Name"),
    _("Empty: the name is made from the address, the link or the interface"),
  );
  o.modalonly = true;
  o.renderWidget = function (section_id, option_index, cfgvalue) {
    const item = sourceOf(section_id);
    this.placeholder = item ? main.sourceAutoLabel(item) : section_id;
    return form.Value.prototype.renderWidget.call(
      this,
      section_id,
      option_index,
      cfgvalue,
    );
  };
  o.validate = function (section_id, value) {
    return String(value || "").length > 64 ? _("At most 64 characters") : true;
  };
}

const EntryPoint = {
  createSourceContent,
  failureText,
  sourceRemoved,
  sourceWaiting,
};

return baseclass.extend(EntryPoint);
