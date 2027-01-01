"use strict";
"require view";
"require form";
"require baseclass";
"require network";
"require uci";
"require ui";
"require view.svoboda.main as main";

// Settings content
"require view.svoboda.settings as settings";

// Servers (sources) and rules content
"require view.svoboda.source as source";
"require view.svoboda.rules as rules";

// Tunnels, DNS-only rules and in-router VPN servers content
"require view.svoboda.tunnels as tunnels";
"require view.svoboda.dnsrules as dnsrules";
"require view.svoboda.servers as vpnservers";

// BitTorrent content
"require view.svoboda.bittorrent as bittorrent";

// Dashboard content
"require view.svoboda.dashboard as dashboard";

// Diagnostic content
"require view.svoboda.diagnostic as diagnostic";

// Backup and migration content
"require view.svoboda.backup as backup";

// The sources, the rules and their rows are sections of one file, and its names are one
// namespace: a source named as a rule would merge into it. A new source or rule gets the first
// name of its kind that no section has (src1, src2…, rule1, rule2…); direct and block name
// where a row goes without a server and are never given. Nor is a name rows or the settings
// still name (a source deleted keeps the rows that show it as deleted): the new section would
// take them over silently.
// The detour an outbound JSON names: another source by its name, as the "Through" of a row
function jsonDetour(text) {
  try {
    const value = JSON.parse(String(text || "").replace(/^\ufeff/, ""));
    return value && typeof value.detour === "string" ? value.detour.trim() : "";
  } catch (e) {
    return "";
  }
}

function freeName(prefix, onRouter) {
  const deleted =
    (uci.state && uci.state.deletes && uci.state.deletes.svoboda) || {};
  // a name still named somewhere is not given to a new section: the rows of the rules and the
  // detours of outbound JSONs would take the new one for the old one
  const named = new Set(
    [].concat(
      ...[...uci.sections("svoboda"), ...Object.values(onRouter)].map((item) =>
        item[".type"] === "member"
          ? [item.section, item.source, item.via]
          : [
              jsonDetour(item.outbound_json),
              item.server,
              item.routing_section,
              item.dns_detour_section,
            ].filter((name) => typeof name === "string" && name !== ""),
      ),
    ),
  );
  for (let index = 1; ; index++) {
    const name = prefix + index;
    if (
      !main.RESERVED_NAMES.includes(name) &&
      !uci.get("svoboda", name) &&
      !onRouter[name] &&
      !deleted[name] &&
      !named.has(name)
    ) {
      return name;
    }
  }
}

// The settings as the router has them now. The page has those it was opened with, and since then
// another page may have added a rule: a new one under the same name would merge into it at Save.
// A router that does not answer keeps nobody from adding: the names of the page are all there is.
function settingsOnRouter() {
  return Promise.resolve()
    .then(() => uci.callLoad("svoboda"))
    .then(
      (values) => values || {},
      () => ({}),
    );
}

// two values of a field alike: a list or one value
function sameValue(a, b) {
  const list = (value) =>
    Array.isArray(value)
      ? value.map(String)
      : value == null || value === ""
        ? []
        : [String(value)];
  return JSON.stringify(list(a)) === JSON.stringify(list(b));
}

// showsAnother tells a list of choices that shows another value than the file has, though nobody has
// touched it: one written by hand that is none of the choices. podkop leaves it out and uses the default,
// which the list shows. That is no change of the user's: staged by an opened window, it hid the notice
// that tells of the value behind "Changes saved but not applied".
// A list of interfaces (DeviceSelect) is a ListValue too, but its choices are the devices of the router
// and it has no keylist (issue 14). It shows several interfaces in the order of its choices, the absent
// ones last, not in that of the file. The order is never the user's, not even when LuCI takes the field
// for changed because the list was opened and closed.
function showsAnother(option, section_id, saved, shown) {
  if (!(option instanceof form.ListValue) || saved == null) {
    return false;
  }
  if (!option.keylist) {
    const anyOrder = (value) => [...L.toArray(value)].sort();
    if (sameValue(anyOrder(shown), anyOrder(saved))) {
      return true;
    }
  } else if (option.keylist.includes(String(saved))) {
    return false;
  }
  const element = option.getUIElement(section_id);
  return !element || !element.isChanged();
}

// The form is staged as LuCI stages a section added or removed (the change is saved to the
// router's staging area, and the form drawn again when asked), but only the fields the user
// changed: a field that shows its default, or a field hidden now, is left to Save, so that
// opening a window changes nothing. A field that does not pass its check does not stop it: it
// is told at Save. A list of rows has only the fields edited in its rows (the switch of a
// rule), a table inside a section (the DNS servers) every field of its rows; the dashboard and the
// diagnostics hold no settings.
function stage(map, render) {
  map.checkDepends();
  const tasks = [];
  const stageSection = (section) => {
    const grid = section instanceof form.GridSection;
    // (a DummyValue holds no setting; to ask the value of one that shows a page starts that page)
    const options = section.children.filter((option) =>
      grid
        ? option.editable && !option.modalonly
        : !(option instanceof form.DummyValue),
    );
    section.cfgsections().forEach((section_id) => {
      options.forEach((option) => {
        if (!option.isActive(section_id)) {
          return;
        }
        if (option instanceof form.SectionValue) {
          stageSection(option.subsection);
          return;
        }
        const saved = option.cfgvalue(section_id);
        const shown = option.formvalue(section_id);
        if (
          !sameValue(shown, saved != null ? saved : option.default) &&
          !showsAnother(option, section_id, saved, shown)
        ) {
          // The form holds what is staged now, as after a load. LuCI writes a field at a save only
          // when it differs from what the form holds: typed back to the value of the file after a
          // dismissed window, a field stayed as it was staged, not as the page showed it.
          tasks.push(
            Promise.resolve(option.parse(section_id))
              .then(() => option.cfgvalue(section_id, shown))
              .catch(() => {}),
          );
        }
      });
    });
  };
  map.children
    .filter(
      (section) =>
        section.sectiontype !== "diagnostic" &&
        section.sectiontype !== "dashboard",
    )
    .forEach(stageSection);
  return Promise.all(tasks)
    .then(() => map.data.save())
    .then(() => (render ? map.load().then(() => map.renderContents()) : null));
}

// A list of sources or of rules, each edited in a window of LuCI. The form is staged before a
// window opens: a window that saves draws the form again from the staged settings, so what
// was changed on the other tabs stays. What the page alone holds while a window is open is the
// window's, then: rows added and deleted, or a Save the router did not take.
function gridSection(grid, prefix, hooks) {
  const map = grid.map;
  // the settings when the window opens, for a Dismiss (unsaved.ts)
  let before = null;
  const opening = () =>
    stage(map).then(() => {
      before = main.heldSettings ? main.heldSettings(uci) : null;
    });
  grid.handleAdd = function () {
    return Promise.all([settingsOnRouter(), opening()]).then(([onRouter]) => {
      // a section waiting to be filled (the empty source of a fresh install, which the rule
      // main names) opens instead of a new one: filled in a new one, it would go nowhere
      const waiting = hooks.waiting ? hooks.waiting() : null;
      if (waiting) {
        return form.GridSection.prototype.renderMoreOptionsModal.call(
          this,
          waiting,
        );
      }
      const name = freeName(prefix, onRouter);
      map.data.add("svoboda", this.sectiontype, name);
      if (hooks.added) {
        hooks.added(name);
      }
      map.addedSection = name;
      return form.GridSection.prototype.renderMoreOptionsModal.call(this, name);
    });
  };
  // a second press on Delete meets another row (removeGuard.ts). (The bundle of an older version the
  // browser may still hold has no guard.)
  const guardRemoval = main.guardRemoval || ((remove) => remove);
  grid.handleRemove = guardRemoval(function (section_id) {
    if (hooks.removed) {
      hooks.removed(section_id);
    }
    map.data.remove("svoboda", section_id);
    return stage(map, true);
  });
  grid.renderMoreOptionsModal = function (section_id, ev) {
    if (this.getActiveModalMap()) {
      return form.GridSection.prototype.renderMoreOptionsModal.call(
        this,
        section_id,
        ev,
      );
    }
    return opening().then(() =>
      form.GridSection.prototype.renderMoreOptionsModal.call(
        this,
        section_id,
        ev,
      ),
    );
  };
  // what the router left out of this source or rule is told in its window. (The bundle of an older
  // version the browser may still hold cannot.)
  grid.addModalOptions = function (section) {
    if (main.followNotices) {
      main.followNotices(section.map, true);
    }
  };
  // LuCI drops the reason a window is not saved: the window tells it (windowSave.ts).
  grid.handleModalSave = function (modalMap, ev) {
    const save = () =>
      form.GridSection.prototype.handleModalSave.call(this, modalMap, ev);
    return main.saveWindow
      ? main.saveWindow(L.dom.findClassInstance(this.getActiveModalMap()), save)
      : save();
  };
  grid.handleModalCancel = function (modalMap, ev, isSaving) {
    const stacked = !!this.getPreviousModalMap();
    const added = !isSaving && !stacked ? map.addedSection : null;
    return Promise.resolve(
      form.GridSection.prototype.handleModalCancel.call(
        this,
        modalMap,
        ev,
        isSaving,
      ),
    ).then(() => {
      if (added != null && hooks.removed) {
        hooks.removed(added);
      }
      // a Dismiss dismisses: nothing of the window goes with the next save of the page
      if (!isSaving && !stacked && before) {
        return main
          .dropUnsaved(uci, before)
          .then((anew) => (anew ? map.load() : null));
      }
    });
  };
}

// LuCI's GridSection renders data-tab = sectiontype and data-tab-title = title, and
// ui.tabs.initTabGroup groups panes by data-tab. Two GridSections on sectiontype "source"
// would otherwise share the "source" tab. Keep sectiontype (cfgsections() uses it for the
// UCI type lookup) and set only the rendered root node's tab attributes.
function onCustomTab(grid, tabId, tabTitle) {
  const renderContents = grid.renderContents;
  grid.renderContents = function (...args) {
    return Promise.resolve(renderContents.apply(this, args)).then((node) => {
      const nodes = Array.isArray(node) ? node : [node];
      nodes.forEach((item) => {
        if (item && typeof item.setAttribute === "function") {
          item.setAttribute("data-tab", tabId);
          item.setAttribute("data-tab-title", tabTitle);
        } else if (item && item.attrs) {
          item.attrs["data-tab"] = tabId;
          item.attrs["data-tab-title"] = tabTitle;
        }
      });
      return node;
    });
  };
  return grid;
}

// Several GridSections inside ONE tab pane (one menu entry, one data-tab on the wrapper).
// Sibling panes with the same data-tab would each get their own <li> in ui.tabs.initTabGroup;
// rendering the extra grids inside this wrapper and returning null from their own render()
// leaves one pane in .cbi-map-tabbed. Inner section roots get no data-tab/data-tab-title of
// their own (LuCI CSS hides [data-tab-title] until data-tab-active="true").
function onSharedTab(grid, otherGrids, tabId, tabTitle) {
  const renderContents = grid.renderContents;
  const others = otherGrids.map((other) => {
    const render = other.render;
    other.render = function () {
      return Promise.resolve(null);
    };
    return () => render.apply(other, []);
  });
  grid.renderContents = function (...args) {
    return Promise.all([
      Promise.resolve(renderContents.apply(this, args)),
      ...others.map((call) => call()),
    ]).then(([node, ...rest]) => {
      [node, ...rest].forEach((item) => {
        if (!item) return;
        if (typeof item.removeAttribute === "function") {
          item.removeAttribute("data-tab");
          item.removeAttribute("data-tab-title");
        } else if (item.attrs) {
          delete item.attrs["data-tab"];
          delete item.attrs["data-tab-title"];
        }
      });
      return E(
        "div",
        {
          class: "prohod-shared-tab",
          "data-tab": tabId,
          "data-tab-title": tabTitle,
        },
        [node, ...rest],
      );
    });
  };
  return grid;
}

// The values of the file as the page staged them
function configModel() {
  const of = (type) => uci.sections("svoboda", type);
  return {
    rules: of("section"),
    sources: of("source"),
    members: of("member"),
  };
}

function ruleTitle(name) {
  const rule = uci.get("svoboda", name);
  return (rule && String(rule.label || "").trim()) || name;
}

function settleWithin(promise, ms, fallback) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    Promise.resolve(promise)
      .then((value) => resolve(value))
      .catch(() => resolve(fallback))
      .finally(() => clearTimeout(timer));
  });
}

const EntryPoint = {
  onCustomTab,
  onSharedTab,
  async render() {
    main.injectGlobalStyles();
    if (main.keepOrder) {
      main.keepOrder(uci);
    }

    // Options of features the installed sing-box does not have are not created. The devices the
    // router knows are offered in "Only for devices" of a rule, none when it does not tell them,
    // and not the router itself (the MACs of its own interfaces); the community lists of the
    // latest release of allow-domains the backend keeps; all are asked at once.
    const [singBoxFeatures, hostHints, routerDevices, communityLists] =
      await Promise.all([
        settleWithin(
          Promise.resolve(main.CustomProhodMethods.getSingBoxFeatures()),
          8000,
          [],
        ),
        settleWithin(
          L.resolveDefault(network.getHostHints(), null),
          8000,
          null,
        ),
        settleWithin(L.resolveDefault(network.getDevices(), []), 8000, []),
        settleWithin(
          L.resolveDefault(main.CustomProhodMethods.getCommunityLists(), null),
          8000,
          null,
        ),
      ]);
    const routerMacs = (routerDevices || [])
      .map((device) => (device && device.getMAC ? device.getMAC() : null))
      .filter(Boolean);

    const prohodMap = new form.Map(
      "svoboda",
      _("Svoboda"),
      _("Configuration for Svoboda service"),
    );
    // Enable tab views
    prohodMap.tabbed = true;

    // Servers tab: subscriptions, links of servers, outbound JSON, interfaces
    const sourcesSection = prohodMap.section(
      form.GridSection,
      "source",
      _("Servers"),
      _(
        "Subscriptions, links of servers and interfaces. The rules take their servers from here. Drag ☰ to put them in the order you like: it changes nothing else.",
      ),
    );
    sourcesSection.hidetitle = true;
    sourcesSection.anonymous = true;
    sourcesSection.addremove = true;
    // the order of the sources is the user's own: the rules name them
    sourcesSection.sortable = true;
    source.createSourceContent(sourcesSection, singBoxFeatures);
    gridSection(sourcesSection, "src", {
      removed: (name) => source.sourceRemoved(name),
      waiting: () => source.sourceWaiting(),
    });

    // Tunnels tab: WireGuard / AmneziaWG .conf profiles (still UCI type "source")
    const tunnelsSection = prohodMap.section(
      form.GridSection,
      "source",
      _("Tunnels"),
      _(
        "WireGuard and AmneziaWG tunnels from .conf profiles. Add a tunnel to a rule's servers like a subscription, or connect one tunnel through another in its settings.",
      ),
    );
    tunnelsSection.hidetitle = true;
    tunnelsSection.anonymous = true;
    tunnelsSection.addremove = true;
    tunnelsSection.sortable = true;
    tunnels.createTunnelsContent(tunnelsSection);
    onCustomTab(tunnelsSection, "tunnels", _("Tunnels"));
    gridSection(tunnelsSection, "tun", {
      added: (name) => tunnels.tunnelAdded(name),
      removed: (name) => tunnels.tunnelRemoved(name),
    });

    // Rules tab: which sites go through which servers
    const rulesSection = prohodMap.section(
      form.GridSection,
      "section",
      _("Rules"),
      _(
        "Which sites go through which servers. When a site is in several rules, the upper one works. Drag ☰ to change the order. The server in use is shown on the dashboard.",
      ),
    );
    rulesSection.hidetitle = true;
    rulesSection.anonymous = true;
    rulesSection.addremove = true;
    rulesSection.sortable = true;
    rules.createRulesContent(
      rulesSection,
      singBoxFeatures,
      hostHints,
      routerMacs,
      communityLists,
    );
    gridSection(rulesSection, "rule", {
      added: (name) => rules.ruleAdded(name),
      removed: (name) => rules.ruleRemoved(name),
    });

    // DNS rules tab: DNS-only domain routing rules (UCI type "dns_rule")
    const dnsRulesSection = prohodMap.section(
      form.GridSection,
      "dns_rule",
      _("DNS rules"),
      _(
        "Send names matching chosen domains to specific DNS servers without adding a traffic routing rule.",
      ),
    );
    dnsRulesSection.hidetitle = true;
    dnsRulesSection.anonymous = false;
    dnsRulesSection.addremove = true;
    dnsRulesSection.sortable = false;
    dnsrules.createDnsRulesContent(dnsRulesSection);
    gridSection(dnsRulesSection, "dns", {});

    // VPN tab: two tables (VPN servers and their clients) inside one tab pane.
    // Names of their sections use prefixes srv/cl (letters and digits: valid UCI names).
    const vpnServers = prohodMap.section(
      form.GridSection,
      "server",
      _("VPN servers"),
      _("VPN servers running on this router that remote clients connect to."),
    );
    vpnServers.hidetitle = false;
    vpnServers.anonymous = true;
    vpnServers.addremove = true;
    vpnServers.sortable = false;
    vpnservers.createServersContent(vpnServers);
    gridSection(vpnServers, "srv", {
      added: (name) => vpnservers.serverAdded(name),
    });

    const vpnClients = prohodMap.section(
      form.GridSection,
      "server_client",
      _("VPN clients"),
      _(
        "Users of the in-router VPN servers and their optional per-client routing.",
      ),
    );
    vpnClients.hidetitle = false;
    vpnClients.anonymous = true;
    vpnClients.addremove = true;
    vpnClients.sortable = false;
    vpnservers.createServerClientsContent(vpnClients);
    gridSection(vpnClients, "cl", {
      added: (name) => vpnservers.clientAdded(name),
    });

    onSharedTab(vpnServers, [vpnClients], "vpn", _("VPN"));

    // Settings tab
    const settingsSection = prohodMap.section(
      form.TypedSection,
      "settings",
      _("Settings"),
    );
    settingsSection.hidetitle = true;
    settingsSection.anonymous = true;
    settingsSection.addremove = false;
    // Make it named [ config settings 'settings' ]
    settingsSection.cfgsections = function () {
      return ["settings"];
    };

    // Render settings content
    settings.createSettingsContent(settingsSection, singBoxFeatures);

    // BitTorrent tab: its options are of the section "settings" too, but LuCI names a tab by the
    // type of its section, so that has a name of its own
    const bitTorrentSection = prohodMap.section(
      form.TypedSection,
      "bittorrent",
      _("BitTorrent"),
    );
    bitTorrentSection.hidetitle = true;
    bitTorrentSection.anonymous = true;
    bitTorrentSection.addremove = false;
    bitTorrentSection.cfgsections = function () {
      return ["settings"];
    };

    // Render BitTorrent content
    bittorrent.createBitTorrentContent(bitTorrentSection);

    // Backup and migration tab
    const backupSection = prohodMap.section(
      form.TypedSection,
      "backup",
      _("Backup"),
    );
    backupSection.hidetitle = true;
    backupSection.anonymous = true;
    backupSection.addremove = false;
    backupSection.cfgsections = function () {
      return ["backup"];
    };
    backup.createBackupContent(backupSection);

    // Diagnostic tab
    const diagnosticSection = prohodMap.section(
      form.TypedSection,
      "diagnostic",
      _("Diagnostics"),
    );
    diagnosticSection.hidetitle = true;
    diagnosticSection.anonymous = true;
    diagnosticSection.addremove = false;
    diagnosticSection.cfgsections = function () {
      return ["diagnostic"];
    };

    // Render diagnostic content
    diagnostic.createDiagnosticContent(diagnosticSection);

    // Dashboard tab
    const dashboardSection = prohodMap.section(
      form.TypedSection,
      "dashboard",
      _("Dashboard"),
    );
    dashboardSection.hidetitle = true;
    dashboardSection.anonymous = true;
    dashboardSection.addremove = false;
    dashboardSection.cfgsections = function () {
      return ["dashboard"];
    };

    // Render dashboard content
    dashboard.createDashboardContent(dashboardSection);

    const openTab = (tab) => {
      const link = document.querySelector(
        'ul.cbi-tabmenu li[data-tab="' + tab + '"] a',
      );
      if (link) {
        link.click();
      }
    };

    // The window of a source or a rule, from its tab
    const openWindow = (tab, grid, name) => {
      openTab(tab);
      return grid.renderMoreOptionsModal(name);
    };

    // What the buttons of the dashboard do on the other tabs. (The bundle of an older version the
    // browser may still hold has no such buttons.)
    if (main.DashboardTab.setPageActions) {
      main.DashboardTab.setPageActions({
        openTab,
        openSetting: (option) => noticePlace("settings", option).show(),
        addServer: () => {
          openTab("source");
          return sourcesSection.handleAdd();
        },
        downloadFailure: (state) =>
          source.failureText(
            state.error_code,
            state.error_args,
            state.error,
            state.attempts,
          ),
      });
    }

    // Where in the page something is that the router left out of the settings, for the list behind the
    // apply bar: of a source or a rule its window with the field in front, of the settings its tab
    // (and the tab inside Settings the field is on)
    const noticePlace = (section, field) => {
      const item = uci.get("svoboda", section);
      const type = item && item[".type"];
      const optionIn = (grid) =>
        grid.children.find(
          (child) => child.option === field && child.modalonly !== false,
        );
      const titleIn = (grid) => {
        const option = optionIn(grid);
        return option ? option.stripTags(String(option.title || "")) : "";
      };
      if (type === "source" || type === "section") {
        const isTunnel =
          type === "source" &&
          (item.type === "tunnel" ||
            field === "tunnel_conf" ||
            field === "tunnel_detour");
        const tab = isTunnel ? "tunnels" : type;
        const grid = isTunnel
          ? tunnelsSection
          : type === "source"
            ? sourcesSection
            : rulesSection;
        return {
          heading:
            type === "source"
              ? (isTunnel ? _("Tunnels") : _("Servers")) +
                " · " +
                main.sourceLabel(item)
              : _("Rules") + " · " + ruleTitle(section),
          field: titleIn(grid),
          show: () =>
            openWindow(tab, grid, section).then(() =>
              main.showField(
                L.dom.findClassInstance(grid.getActiveModalMap()),
                field,
              ),
            ),
        };
      }
      if (section !== "settings") {
        return { heading: section };
      }
      const [tab, grid] = [
        ["bittorrent", bitTorrentSection],
        ["settings", settingsSection],
      ].find(([, one]) => titleIn(one)) || ["settings", settingsSection];
      const inner = optionIn(grid)?.tab;
      return {
        heading:
          tab === "bittorrent"
            ? _("BitTorrent")
            : _("Settings") + (inner ? " → " + grid.tabs[inner].title : ""),
        field: titleIn(grid),
        show: () => {
          openTab(tab);
          main.showField(prohodMap, field);
        },
      };
    };

    // A save by the user first checks the rows of the rules: one that connects through a source that
    // cannot be used keeps the settings from being saved, with the window to fix it. The silent saves
    // of LuCI (a section added or removed, a window saved) are left alone. A link the router does not
    // take keeps nothing from being saved: it is left out, and told.
    const save = prohodMap.save;
    prohodMap.save = function (cb, silent) {
      if (silent) {
        return save.call(this, cb, silent);
      }
      // what the form holds now, the switches of the rules in the list included
      return Promise.resolve(this.parse())
        .catch(() => {})
        .then(() => {
          const model = configModel();
          const rows = main.ruleRowProblems(
            model.rules,
            model.sources,
            model.members,
          );
          if (rows.length) {
            main.showSaveProblems(
              _("Some rows of the rules cannot be used"),
              _(
                "The settings are not saved. These rows connect through a source that cannot be used:",
              ),
              rows.map((row) => ({
                heading:
                  ruleTitle(row.rule) +
                  " · " +
                  (row.role === "fallback" ? _("Fallback") : _("Servers")) +
                  " · " +
                  row.index,
                lines: [row.error],
                show: () => openWindow("section", rulesSection, row.rule),
              })),
            );
            return Promise.reject(new Error("rows of the rules refused"));
          }
          return save.call(this, cb, silent);
        });
    };

    // Inject core service
    main.coreService();

    // The apply bar above the map, on every tab: the changes saved and not applied, and what
    // an apply came to (applyBar.ts). Its Save & Apply is the footer's.
    const applyBar = main.createApplyBar({
      saveApply: (ev) => this.handleSaveApply(ev, "0"),
      place: noticePlace,
    });
    if (main.followNotices) {
      main.followNotices(prohodMap);
    }

    // The version bar under it: the page and the backend are of different versions
    // (versionBar.ts). The bundle of 0.8.22 the browser may still hold has none, and must not
    // stop the page for that.
    const bars = [applyBar];
    if (main.createVersionBar) {
      bars.push(main.createVersionBar());
    }

    // LuCI's dom.append turns null array items into a text node ("null") and initTabGroup
    // then fails on it: a shared-tab inner grid returns null as its top-level pane because
    // its rendered node already sits inside the outer wrapper's shared tab element.
    const renderChildren = prohodMap.renderChildren.bind(prohodMap);
    prohodMap.renderChildren = (...args) =>
      renderChildren(...args).then((nodes) =>
        nodes.filter((item) => item != null),
      );

    return prohodMap.render().then((node) => [...bars, node]);
  },
};

return view.extend(EntryPoint);
