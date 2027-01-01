import { executeShellCommand } from '../../../helpers';
import { callBaseMethod } from './callBaseMethod';
import { ClashAPI, Prohod } from '../../types';
import { loadArguments } from '../../../validators/validateRequestHeader';

export const ProhodShellMethods = {
  checkDNSAvailable: async () =>
    callBaseMethod<Prohod.DnsCheckResult>(
      Prohod.AvailableMethods.CHECK_DNS_AVAILABLE,
    ),
  checkFakeIP: async () =>
    callBaseMethod<Prohod.FakeIPCheckResult>(
      Prohod.AvailableMethods.CHECK_FAKEIP,
    ),
  checkFakeIPClient: async (label: string) =>
    callBaseMethod<Prohod.FakeIPClientCheckResult>(
      Prohod.AvailableMethods.CHECK_FAKEIP_CLIENT,
      [label],
    ),
  // with a label and a port this browser opens connections to meanwhile (knockFakeIpRepeatedly);
  // the backend waits up to 5 s for one
  checkBrowserDns: async (label: string, port: number) =>
    callBaseMethod<Prohod.BrowserDnsResult>(
      Prohod.AvailableMethods.CHECK_BROWSER_DNS,
      [label, String(port)],
    ),
  checkNftRules: async (label: string) =>
    callBaseMethod<Prohod.NftRulesCheckResult>(
      Prohod.AvailableMethods.CHECK_NFT_RULES,
      [label],
    ),
  getStatus: async () =>
    callBaseMethod<Prohod.GetStatus>(Prohod.AvailableMethods.GET_STATUS),
  // the state of the rules by the command of the program, which says also that no backend runs
  // (the running one is asked by the method rules, methods/custom/getRules)
  rules: async () =>
    callBaseMethod<Prohod.RulesReport>(Prohod.AvailableMethods.RULES),
  checkSingBox: async () =>
    callBaseMethod<Prohod.SingBoxCheckResult>(
      Prohod.AvailableMethods.CHECK_SING_BOX,
    ),
  getSingBoxStatus: async () =>
    callBaseMethod<Prohod.GetSingBoxStatus>(
      Prohod.AvailableMethods.GET_SING_BOX_STATUS,
    ),
  getClashApiProxies: async () =>
    callBaseMethod<ClashAPI.Proxies>(Prohod.AvailableMethods.CLASH_API, [
      Prohod.AvailableClashAPIMethods.GET_PROXIES,
    ]),
  // the wait of each check URL: the backend tries a second one when the first does not answer,
  // one after the other, both within 12 s (oneOffBudget), under the 15 s of the call
  getClashApiProxyLatency: async (tag: string) =>
    callBaseMethod<Prohod.GetClashApiProxyLatency>(
      Prohod.AvailableMethods.CLASH_API,
      [Prohod.AvailableClashAPIMethods.GET_PROXY_LATENCY, tag, '5000'],
    ),
  // the test of a rule's selector is a round of the rule's URL test (or its one server alone,
  // 5 s a URL); this is the deadline of the whole round in sing-box, as groupWaitMax of the
  // backend: dead servers first in a long list hold the slots, and a shorter round never
  // reaches the live ones
  getClashApiGroupLatency: async (tag: string) =>
    callBaseMethod<Prohod.GetClashApiGroupLatency>(
      Prohod.AvailableMethods.CLASH_API,
      [Prohod.AvailableClashAPIMethods.GET_GROUP_LATENCY, tag, '12000'],
    ),
  setClashApiGroupProxy: async (group: string, proxy: string) =>
    callBaseMethod<Prohod.ChoiceReply>(Prohod.AvailableMethods.CLASH_API, [
      Prohod.AvailableClashAPIMethods.SET_GROUP_PROXY,
      group,
      proxy,
    ]),
  restart: async () =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.RESTART,
      [],
      '/etc/init.d/svoboda',
    ),
  start: async () =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.START,
      [],
      '/etc/init.d/svoboda',
    ),
  stop: async () =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.STOP,
      [],
      '/etc/init.d/svoboda',
    ),
  enable: async () =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.ENABLE,
      [],
      '/etc/init.d/svoboda',
    ),
  disable: async () =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.DISABLE,
      [],
      '/etc/init.d/svoboda',
    ),
  // with the label and the port of a check name this browser opens connections to while
  // the report is made, the report tells what became of them (it waits up to 5 s for one)
  globalCheck: async (label?: string, port?: number) =>
    callBaseMethod<unknown>(
      Prohod.AvailableMethods.GLOBAL_CHECK,
      label && port ? [label, String(port)] : [],
      '/usr/bin/svoboda',
      // LuCI aborts a call after 20 s whatever is asked here
      19000,
    ),
  // how the tests of the outbounds a global check could not wait for go on in the backend
  outboundCheckState: async (id: string) =>
    callBaseMethod<Prohod.OutboundCheck>(
      Prohod.AvailableMethods.OUTBOUND_CHECK_STATE,
      [id],
    ),
  // the version of the backend that runs (of the installed program when none runs), '' when
  // nothing answers. A line of text, not JSON, which a build named by its date (0.24112026) is
  showVersion: async () => {
    const { stdout } = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: [Prohod.AvailableMethods.SHOW_VERSION],
    });
    return stdout.trim();
  },
  showSingBoxConfig: async () =>
    callBaseMethod<unknown>(Prohod.AvailableMethods.SHOW_SING_BOX_CONFIG),
  checkLinks: async (links: string[]) =>
    callBaseMethod<Prohod.LinkCheck[]>(
      Prohod.AvailableMethods.CHECK_LINKS,
      links,
    ),
  checkLogs: async () =>
    callBaseMethod<unknown>(Prohod.AvailableMethods.CHECK_LOGS),
  getSystemInfo: async () =>
    callBaseMethod<Prohod.GetSystemInfo>(
      Prohod.AvailableMethods.GET_SYSTEM_INFO,
    ),
  getSingBoxFeatures: async () =>
    callBaseMethod<string[]>(Prohod.AvailableMethods.GET_SING_BOX_FEATURES),
  getCommunityLists: async () =>
    callBaseMethod<Prohod.CommunityLists>(
      Prohod.AvailableMethods.COMMUNITY_LISTS,
    ),
  // the router downloads the list of an address of the form: directly, or through its
  // servers when the provider is blocked; LuCI aborts a call after 20 s
  subscriptionLoad: async (address: string, request?: Prohod.ListRequest) =>
    callBaseMethod<Prohod.SubscriptionPreview>(
      Prohod.AvailableMethods.SUBSCRIPTION_LOAD,
      loadArguments(address, request),
      '/usr/bin/svoboda',
      19000,
    ),
  // the same as a job of the router the page asks about: a download is not bound by the 20 s
  // of a call (start, state, cancel; each answers at once)
  subscriptionLoadStart: async (
    address: string,
    request?: Prohod.ListRequest,
  ) =>
    callBaseMethod<Prohod.LoadJob>(
      Prohod.AvailableMethods.SUBSCRIPTION_LOAD_START,
      loadArguments(address, request),
      '/usr/bin/svoboda',
      5000,
    ),
  subscriptionLoadState: async (id: string) =>
    callBaseMethod<Prohod.LoadJob>(
      Prohod.AvailableMethods.SUBSCRIPTION_LOAD_STATE,
      [id],
      '/usr/bin/svoboda',
      5000,
    ),
  subscriptionLoadCancel: async (id: string) =>
    callBaseMethod<Prohod.LoadJob>(
      Prohod.AvailableMethods.SUBSCRIPTION_LOAD_CANCEL,
      [id],
      '/usr/bin/svoboda',
      5000,
    ),
  subscriptionStatus: async () =>
    callBaseMethod<Prohod.SubscriptionState[]>(
      Prohod.AvailableMethods.SUBSCRIPTION_STATUS,
    ),
  // starts a download of the list of a subscription now; subscriptionStatus tells how it goes
  subscriptionUpdateStart: async (name: string) =>
    callBaseMethod<Prohod.SubscriptionState[]>(
      Prohod.AvailableMethods.SUBSCRIPTION_UPDATE_START,
      [name],
      '/usr/bin/svoboda',
      10000,
    ),
  groupCheck: async (check: Prohod.GroupCheck) =>
    callBaseMethod<Prohod.GroupPreview>(
      Prohod.AvailableMethods.GROUP_CHECK,
      [JSON.stringify(check)],
      '/usr/bin/svoboda',
      19000,
    ),
  serviceConflicts: async () =>
    callBaseMethod<Prohod.PortConflictsReport>(
      Prohod.AvailableMethods.PORT_CONFLICTS,
    ),
  serviceSwitch: async (
    action: 'start' | 'confirm' | 'cancel',
    seconds?: number,
  ) =>
    callBaseMethod<Prohod.ServiceSwitchStatus>(
      Prohod.AvailableMethods.SERVICE_SWITCH,
      seconds !== undefined ? [action, String(seconds)] : [action],
      '/usr/bin/svoboda',
      19000,
    ),
  serviceSwitchStatus: async () =>
    callBaseMethod<Prohod.ServiceSwitchStatus>(
      Prohod.AvailableMethods.SERVICE_SWITCH_STATUS,
    ),
};
