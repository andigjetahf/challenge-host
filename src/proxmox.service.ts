import axios, { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import https from 'https';

export interface ProxmoxConfig {
  baseUrl: string; // e.g. https://192.168.200.201:8006/api2/json
  tokenId?: string; // e.g. root@pam!ctf or CTFAdmin@harryfultz.local!ctf
  tokenSecret?: string;
  username?: string;
  password?: string;
  defaultNode: string; // e.g. pms1
  defaultStorage: string; // e.g. local-lvm
  defaultBridge: string; // e.g. vmbr0 or localnetwork
}

export interface HardwareSpecs {
  cores?: number;
  memoryMB?: number;
  diskGB?: number;
  swapMB?: number;
  storagePool?: string;
  sourceNode?: string | null;
}

export interface ProvisionResult {
  vmid: number;
  node: string;
  ipAddress?: string;
  status: string;
  hostname: string;
}

export interface ProxmoxNodeMetrics {
  node: string;
  status: 'online' | 'offline' | string;
  cpuPercent: number;
  maxCpu: number;
  ramUsedMB: number;
  ramTotalMB: number;
  freeRamMB: number;
  diskUsedGB: number;
  diskTotalGB: number;
  freeDiskGB: number;
  activeGuests: number;
  uptime: number;
}

interface GuestLocation {
  node: string;
  type: 'lxc' | 'qemu';
  name?: string;
  status?: string;
  isTemplate: boolean;
}

interface RetriableAxiosConfig extends InternalAxiosRequestConfig {
  _retriedAuth?: boolean;
}

function cleanEnvValue(val?: string): string {
  if (!val) return '';
  return val.trim().replace(/^(['"])(.*)\1$/, '$2').trim();
}

function normalizeProxmoxBaseUrl(rawUrl: string): string {
  const cleaned = cleanEnvValue(rawUrl).replace(/\/+$/, '');
  if (!cleaned) return 'https://192.168.200.201:8006/api2/json';
  if (/\/api2\/json$/i.test(cleaned)) return cleaned;
  return `${cleaned}/api2/json`;
}

function parseDiskSizeGB(diskConfigStr?: string): number {
  if (!diskConfigStr) return 0;
  const match = String(diskConfigStr).match(/size=(\d+(?:\.\d+)?)([KMGTP]?)/i);
  if (!match) return 0;
  const value = parseFloat(match[1]);
  const unit = (match[2] || 'G').toUpperCase();
  if (unit === 'T') return value * 1024;
  if (unit === 'M') return value / 1024;
  if (unit === 'K') return value / (1024 * 1024);
  return value;
}

function extractProxmoxError(err: any): string {
  const status = err?.response?.status;
  const data = err?.response?.data;
  let detail = '';

  if (data) {
    if (typeof data === 'string') {
      detail = data.slice(0, 300);
    } else if (data.errors && typeof data.errors === 'object') {
      detail = Object.entries(data.errors)
        .map(([k, v]) => `${k}: ${v}`)
        .join('; ');
    } else if (data.message) {
      detail = String(data.message);
    }
  }

  const base = err?.message || String(err);
  if (status && detail) return `HTTP ${status} (${base}): ${detail}`;
  if (status) return `HTTP ${status} (${base})`;
  if (err?.code) return `${err.code}: ${base}`;
  return base;
}

export class ProxmoxService {
  private client: AxiosInstance;
  private config: ProxmoxConfig;
  private ticket?: string;
  private csrfToken?: string;
  private ticketExpiresAt = 0;
  private ticketPromise: Promise<void> | null = null;
  private preferTicketAuth = false;
  private lastError: string | null = null;
  private lastSuccessAt: string | null = null;

  constructor(rawConfig: ProxmoxConfig) {
    const cleanedUsername = cleanEnvValue(rawConfig.username || 'root@pam');
    const resolvedUsername = cleanedUsername.includes('@')
      ? cleanedUsername
      : `${cleanedUsername}@pam`;

    this.config = {
      baseUrl: normalizeProxmoxBaseUrl(rawConfig.baseUrl),
      tokenId: cleanEnvValue(rawConfig.tokenId),
      tokenSecret: cleanEnvValue(rawConfig.tokenSecret),
      username: resolvedUsername,
      password: cleanEnvValue(rawConfig.password),
      defaultNode: cleanEnvValue(rawConfig.defaultNode) || 'pms1',
      defaultStorage: cleanEnvValue(rawConfig.defaultStorage) || 'TrueNas',
      defaultBridge: cleanEnvValue(rawConfig.defaultBridge) || 'vmbr0',
    };

    const httpsAgent = new https.Agent({ rejectUnauthorized: false });

    this.client = axios.create({
      baseURL: this.config.baseUrl,
      timeout: 30000,
      httpsAgent,
    });

    // Request interceptor: attach either API Token or Username/Password Ticket
    this.client.interceptors.request.use(async (req) => {
      const hasToken = Boolean(this.config.tokenId && this.config.tokenSecret);
      const hasPassword = Boolean(this.config.username && this.config.password);

      if (hasToken && !this.preferTicketAuth) {
        req.headers.set('Authorization', `PVEAPIToken=${this.config.tokenId}=${this.config.tokenSecret}`);
      } else if (hasPassword) {
        await this.ensureTicket();
        if (this.ticket) {
          req.headers.set('Cookie', `PVEAuthCookie=${this.ticket}`);
        }
        if (this.csrfToken && req.method && req.method.toLowerCase() !== 'get') {
          req.headers.set('CSRFPreventionToken', this.csrfToken);
        }
      }
      return req;
    });

    // Response interceptor: transparent failover from invalid/restricted API token -> ticket auth,
    // and automatic ticket refresh on 401 expiry
    this.client.interceptors.response.use(
      (res) => {
        this.lastError = null;
        this.lastSuccessAt = new Date().toISOString();
        return res;
      },
      async (err) => {
        const originalReq = err?.config as RetriableAxiosConfig | undefined;
        const status = err?.response?.status;
        const hasPassword = Boolean(this.config.username && this.config.password);
        const hasToken = Boolean(this.config.tokenId && this.config.tokenSecret);

        if (
          originalReq &&
          !originalReq._retriedAuth &&
          !String(originalReq.url || '').includes('/access/ticket') &&
          (status === 401 || status === 403) &&
          hasPassword
        ) {
          originalReq._retriedAuth = true;

          if (hasToken && !this.preferTicketAuth) {
            console.warn(
              `[ProxmoxService] API Token (${this.config.tokenId}) rejected with HTTP ${status}. Falling back to Ticket auth (${this.config.username})...`
            );
            this.preferTicketAuth = true;
            this.ticket = undefined;
            this.csrfToken = undefined;
            this.ticketExpiresAt = 0;
            originalReq.headers.delete('Authorization');
            await this.ensureTicket();
            return this.client.request(originalReq);
          }

          if (status === 401) {
            console.warn('[ProxmoxService] Ticket expired/rejected (401). Re-authenticating...');
            this.ticket = undefined;
            this.csrfToken = undefined;
            this.ticketExpiresAt = 0;
            await this.ensureTicket();
            return this.client.request(originalReq);
          }
        }

        this.lastError = extractProxmoxError(err);
        return Promise.reject(err);
      }
    );
  }

  private hasTokenConfigured(): boolean {
    return Boolean(this.config.tokenId && this.config.tokenSecret);
  }

  private hasPasswordConfigured(): boolean {
    return Boolean(this.config.username && this.config.password);
  }

  public getAuthModeLabel(): string {
    if (this.hasTokenConfigured() && !this.preferTicketAuth) {
      return `token:${this.config.tokenId}`;
    }
    if (this.hasPasswordConfigured()) {
      return `ticket:${this.config.username}`;
    }
    return 'none';
  }

  private async ensureTicket(): Promise<void> {
    if (this.ticket && Date.now() < this.ticketExpiresAt) {
      return;
    }
    if (this.ticketPromise) {
      return this.ticketPromise;
    }

    this.ticketPromise = (async () => {
      try {
        if (!this.config.username || !this.config.password) {
          throw new Error('Missing PROXMOX_USERNAME or PROXMOX_PASSWORD in .env');
        }

        const params = new URLSearchParams();
        params.append('username', this.config.username);
        params.append('password', this.config.password);

        const res = await axios.post(`${this.config.baseUrl}/access/ticket`, params.toString(), {
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          timeout: 12000,
          httpsAgent: new https.Agent({ rejectUnauthorized: false }),
        });

        this.ticket = res.data?.data?.ticket;
        this.csrfToken = res.data?.data?.CSRFPreventionToken;
        if (!this.ticket) {
          throw new Error('Proxmox /access/ticket returned empty ticket');
        }
        // Valid for 2 hours; refresh at 90 minutes
        this.ticketExpiresAt = Date.now() + 90 * 60 * 1000;
        console.log(`[ProxmoxService] Ticket authentication succeeded as ${this.config.username}`);
      } catch (err: any) {
        const msg = extractProxmoxError(err);
        this.lastError = `Ticket auth failed (${this.config.username}): ${msg}`;
        console.error(`[ProxmoxService] ${this.lastError}`);
        throw new Error(`Proxmox authentication failed (${this.config.username}): ${msg}`);
      } finally {
        this.ticketPromise = null;
      }
    })();

    return this.ticketPromise;
  }

  /**
   * Diagnostic check called on startup and via /api/diagnostic
   */
  async getDiagnosticStatus(): Promise<{
    connected: boolean;
    baseUrl: string;
    authMode: string;
    tokenConfigured: boolean;
    passwordConfigured: boolean;
    nodes: string[];
    error: string | null;
    lastSuccessAt: string | null;
  }> {
    try {
      const nodes = await this.getClusterNodes(true);
      return {
        connected: true,
        baseUrl: this.config.baseUrl,
        authMode: this.getAuthModeLabel(),
        tokenConfigured: this.hasTokenConfigured(),
        passwordConfigured: this.hasPasswordConfigured(),
        nodes: nodes.map((n: any) => `${n.node}:${n.status}`),
        error: null,
        lastSuccessAt: this.lastSuccessAt,
      };
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      this.lastError = msg;
      return {
        connected: false,
        baseUrl: this.config.baseUrl,
        authMode: this.getAuthModeLabel(),
        tokenConfigured: this.hasTokenConfigured(),
        passwordConfigured: this.hasPasswordConfigured(),
        nodes: [],
        error: msg,
        lastSuccessAt: this.lastSuccessAt,
      };
    }
  }

  /**
   * Poll a Proxmox async task (UPID) until completion or error.
   */
  async waitForTask(node: string, upid?: string, timeoutMs = 120000): Promise<void> {
    if (!upid || typeof upid !== 'string' || !upid.startsWith('UPID:')) {
      await new Promise((r) => setTimeout(r, 3000));
      return;
    }

    const taskNode = upid.split(':')[1] || node;
    const encodedUpid = encodeURIComponent(upid);
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 1500));
      try {
        const res = await this.client.get(`/nodes/${taskNode}/tasks/${encodedUpid}/status`);
        const task = res.data?.data;
        if (task?.status === 'stopped') {
          if (task.exitstatus && task.exitstatus !== 'OK') {
            throw new Error(`Proxmox task failed on ${taskNode}: ${task.exitstatus}`);
          }
          return;
        }
      } catch (err: any) {
        if (err?.message?.startsWith('Proxmox task failed')) {
          throw err;
        }
      }
    }

    throw new Error(`Timed out waiting for Proxmox task on ${taskNode}: ${upid}`);
  }

  /**
   * Resolve which cluster node currently owns a given VMID/CTID and whether it's a template/running.
   */
  async findGuestLocation(vmid: number): Promise<GuestLocation | null> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const items = res.data?.data || [];
      const found = items.find((item: any) => Number(item.vmid) === Number(vmid));
      if (found && found.node) {
        return {
          node: String(found.node),
          type: found.type === 'qemu' ? 'qemu' : 'lxc',
          name: found.name ? String(found.name) : undefined,
          status: found.status ? String(found.status) : undefined,
          isTemplate: found.template === 1 || found.template === true,
        };
      }
    } catch (err: any) {
      console.warn(`[ProxmoxService] findGuestLocation(${vmid}) failed:`, extractProxmoxError(err));
    }
    return null;
  }

  /**
   * Resolve valid storage pool on the given node for 'rootdir' (LXC) or 'images' (QEMU).
   */
  async resolveStorageForNode(
    node: string,
    requestedStorage: string | undefined,
    requiredContent: 'rootdir' | 'images'
  ): Promise<string | undefined> {
    try {
      const res = await this.client.get(`/nodes/${node}/storage`, {
        params: { enabled: 1, content: requiredContent },
      });
      const available: any[] = Array.isArray(res.data?.data) ? res.data.data : [];
      if (available.length === 0) return requestedStorage;

      const names = available.map((s) => String(s.storage));
      if (requestedStorage && names.includes(requestedStorage)) {
        return requestedStorage;
      }

      if (requestedStorage) {
        console.warn(
          `[ProxmoxService] Storage '${requestedStorage}' on node ${node} does not support '${requiredContent}'. Available: [${names.join(', ')}]`
        );
      }

      for (const pref of ['local-lvm', 'TrueNas', 'local']) {
        if (names.includes(pref)) return pref;
      }
      return names[0];
    } catch {
      return requestedStorage;
    }
  }

  /**
   * Discover bridges and SDN VNets on a node so cloned containers never attach to a non-existent bridge.
   */
  async resolveBridgeForNode(node: string, existingNet0?: string): Promise<string> {
    const existingBridgeMatch = existingNet0 ? String(existingNet0).match(/bridge=([^,\s]+)/i) : null;
    const existingBridge = existingBridgeMatch?.[1];

    const validBridges = new Set<string>();
    try {
      const [netRes, vnetRes] = await Promise.all([
        this.client.get(`/nodes/${node}/network`).catch(() => null),
        this.client.get('/cluster/sdn/vnets').catch(() => null),
      ]);

      const ifaces = netRes?.data?.data || [];
      for (const iface of ifaces) {
        if (
          iface?.iface &&
          (iface.type === 'bridge' || iface.type === 'OVSBridge' || iface.iface === 'localnetwork')
        ) {
          validBridges.add(String(iface.iface));
        }
      }

      const vnets = vnetRes?.data?.data || [];
      for (const vnet of vnets) {
        if (vnet?.vnet) {
          validBridges.add(String(vnet.vnet));
        }
      }
    } catch {
      // ignore discovery failures
    }

    if (validBridges.size > 0) {
      if (existingBridge && validBridges.has(existingBridge)) {
        return existingBridge;
      }
      if (this.config.defaultBridge && validBridges.has(this.config.defaultBridge)) {
        return this.config.defaultBridge;
      }
      if (validBridges.has('localnetwork')) {
        return 'localnetwork';
      }
      if (validBridges.has('vmbr0')) {
        return 'vmbr0';
      }
      return Array.from(validBridges)[0];
    }

    return existingBridge || this.config.defaultBridge || 'localnetwork';
  }

  /**
   * Dynamically find an unused IPv4 on the LAN subnet ONLY if DHCP fails after timeout.
   */
  async allocateFallbackStaticIp(): Promise<{ ip: string; gateway: string } | null> {
    const subnetBase = cleanEnvValue(process.env.PROXMOX_FALLBACK_SUBNET) || '192.168.200';
    const gateway = cleanEnvValue(process.env.PROXMOX_FALLBACK_GATEWAY) || `${subnetBase}.1`;
    const startRange = 160;
    const endRange = 240;

    try {
      const usedIps = new Set<string>([
        gateway,
        `${subnetBase}.11`,
        `${subnetBase}.12`,
        `${subnetBase}.13`,
        `${subnetBase}.14`,
        `${subnetBase}.15`,
        `${subnetBase}.201`,
        `${subnetBase}.202`,
        `${subnetBase}.203`,
      ]);

      const clusterRes = await this.client.get('/cluster/resources?type=vm');
      const items = clusterRes.data?.data || [];
      for (const item of items) {
        if (item.node && item.vmid && item.type === 'lxc') {
          try {
            if (item.status === 'running') {
              const ifRes = await this.client
                .get(`/nodes/${item.node}/lxc/${item.vmid}/interfaces`)
                .catch(() => null);
              for (const iface of ifRes?.data?.data || []) {
                if (iface.inet) usedIps.add(String(iface.inet).split('/')[0].trim());
              }
            }
            const cfgRes = await this.client
              .get(`/nodes/${item.node}/lxc/${item.vmid}/config`)
              .catch(() => null);
            const net0 = String(cfgRes?.data?.data?.net0 || '');
            const ipMatch = net0.match(/ip=(\d+\.\d+\.\d+\.\d+)/);
            if (ipMatch) usedIps.add(ipMatch[1]);
          } catch {
            // ignore
          }
        }
      }

      for (let i = startRange; i <= endRange; i++) {
        const candidate = `${subnetBase}.${i}`;
        if (!usedIps.has(candidate)) {
          return { ip: candidate, gateway };
        }
      }
    } catch (err: any) {
      console.warn('[ProxmoxService] allocateFallbackStaticIp failed:', extractProxmoxError(err));
    }

    return null;
  }

  /**
   * Get next available VMID in the Proxmox cluster (>= 300 reserved for student labs).
   */
  async getNextVmId(): Promise<number> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const vms = res.data?.data || [];
      const usedIds = new Set<number>(vms.map((v: any) => parseInt(v.vmid, 10)));

      let candidate = 300;
      while (usedIds.has(candidate)) {
        candidate++;
      }
      return candidate;
    } catch {
      try {
        const res = await this.client.get('/cluster/nextid');
        if (res.data?.data) {
          return parseInt(res.data.data, 10);
        }
      } catch {
        // ignore
      }
      return Math.floor(Math.random() * 600) + 300;
    }
  }

  /**
   * Clone and Provision a Proxmox LXC Container (CT) with cross-node placement & hardware specs
   */
  async provisionLxc(
    node: string,
    templateId: number,
    hostname: string,
    specs: HardwareSpecs
  ): Promise<ProvisionResult> {
    const location = await this.findGuestLocation(templateId);
    if (!location && specs.sourceNode == null) {
      throw new Error(
        `Template/Container ID ${templateId} was not found in Proxmox cluster (${this.config.baseUrl}, auth=${this.getAuthModeLabel()}).`
      );
    }

    if (location?.type === 'qemu') {
      throw new Error(
        `ID ${templateId} (${location.name || templateId}) on ${location.node} is a QEMU VM, not an LXC container. Change Runtime Type to QEMU VM.`
      );
    }

    if (location && !location.isTemplate && location.status === 'running') {
      throw new Error(
        `LXC CT ${templateId} (${location.name || templateId}) on ${location.node} is currently RUNNING and not a Template. Convert CT ${templateId} to a Template or stop it in Proxmox before cloning.`
      );
    }

    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = await this.getNextVmId();
    const safeHostname = hostname.replace(/[^a-zA-Z0-9-]/g, '-').replace(/-+$/, '').slice(0, 63) || `ctf-${vmid}`;
    const resolvedStorage = await this.resolveStorageForNode(
      targetNode,
      specs.storagePool || this.config.defaultStorage,
      'rootdir'
    );

    console.log(
      `[ProxmoxService] Cloning LXC CT ${templateId} (on ${sourceNode}) -> VMID ${vmid} target node ${targetNode} (storage: ${resolvedStorage || 'default'})...`
    );

    let actualNode = targetNode;

    // 1. Clone LXC (with target/storage fallbacks)
    if (sourceNode === targetNode) {
      try {
        const clonePayload: Record<string, any> = {
          newid: vmid,
          hostname: safeHostname,
          full: 1,
        };
        if (resolvedStorage) clonePayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, clonePayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data);
      } catch (sameCloneErr: any) {
        if (resolvedStorage) {
          console.warn(
            `[ProxmoxService] LXC clone with storage='${resolvedStorage}' failed (${extractProxmoxError(sameCloneErr)}). Retrying with template default storage...`
          );
          const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
            newid: vmid,
            hostname: safeHostname,
            full: 1,
          });
          await this.waitForTask(sourceNode, cloneRes.data?.data);
        } else {
          throw new Error(`Proxmox LXC clone failed on ${sourceNode}: ${extractProxmoxError(sameCloneErr)}`);
        }
      }
      actualNode = targetNode;
    } else {
      try {
        const crossPayload: Record<string, any> = {
          newid: vmid,
          target: targetNode,
          hostname: safeHostname,
          full: 1,
        };
        if (resolvedStorage) crossPayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, crossPayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        console.warn(
          `[ProxmoxService] Direct cross-node LXC clone ${sourceNode} -> ${targetNode} rejected (${extractProxmoxError(crossCloneErr)}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
          newid: vmid,
          hostname: safeHostname,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = { target: targetNode };
          if (resolvedStorage) {
            migPayload['target-storage'] = resolvedStorage;
          }
          const migRes = await this.client.post(`/nodes/${sourceNode}/lxc/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] LXC offline migration ${sourceNode} -> ${targetNode} failed (${extractProxmoxError(migErr)}); continuing on ${sourceNode}.`
          );
          actualNode = sourceNode;
        }
      }
    }

    // 2. Inspect cloned CT config so we preserve its valid bridge (e.g. localnetwork) & disk size
    let currentCfg: Record<string, any> = {};
    try {
      const cfgRes = await this.client.get(`/nodes/${actualNode}/lxc/${vmid}/config`);
      currentCfg = cfgRes.data?.data || {};
    } catch {
      // ignore
    }

    // Apply CPU/RAM independently first so a network warning never blocks hardware sizing
    const hwPayload: Record<string, any> = {};
    if (specs.cores) hwPayload.cores = specs.cores;
    if (specs.memoryMB) hwPayload.memory = specs.memoryMB;
    if (specs.swapMB !== undefined) hwPayload.swap = specs.swapMB;

    if (Object.keys(hwPayload).length > 0) {
      console.log(`[ProxmoxService] Applying CPU/RAM on CT ${vmid} (${actualNode}):`, hwPayload);
      try {
        await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, hwPayload);
      } catch (hwErr: any) {
        console.warn(`[ProxmoxService] CPU/RAM warning on CT ${vmid}:`, extractProxmoxError(hwErr));
      }
    }

    // Resolve the actual node bridge (keeps template's 'localnetwork' if present on node!)
    const existingNet0 = typeof currentCfg.net0 === 'string' ? currentCfg.net0 : '';
    const resolvedBridge = await this.resolveBridgeForNode(actualNode, existingNet0);
    const hwaddrMatch = existingNet0.match(/hwaddr=([^,\s]+)/i);
    const hwaddrPart = hwaddrMatch ? `hwaddr=${hwaddrMatch[1]},` : '';
    const dhcpNet0 = `name=eth0,bridge=${resolvedBridge},${hwaddrPart}ip=dhcp`;

    console.log(`[ProxmoxService] Setting net0 on CT ${vmid} (${actualNode}): ${dhcpNet0}`);
    try {
      await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, { net0: dhcpNet0 });
    } catch (netErr: any) {
      console.warn(`[ProxmoxService] net0 config warning on CT ${vmid}:`, extractProxmoxError(netErr));
    }

    // 3. Apply Disk Size if larger than cloned template disk
    if (specs.diskGB && specs.diskGB > 0) {
      try {
        const currentGB = parseDiskSizeGB(currentCfg.rootfs);
        if (specs.diskGB > currentGB) {
          console.log(`[ProxmoxService] Resizing LXC ${vmid} rootfs from ${currentGB}G to ${specs.diskGB}G`);
          const resizeRes = await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/resize`, {
            disk: 'rootfs',
            size: `${specs.diskGB}G`,
          });
          if (resizeRes.data?.data) {
            await this.waitForTask(actualNode, resizeRes.data.data);
          }
        }
      } catch (resizeErr: any) {
        console.warn(`[ProxmoxService] LXC disk resize skipped on ${vmid}:`, extractProxmoxError(resizeErr));
      }
    }

    // 4. Start the container
    console.log(`[ProxmoxService] Starting LXC CT ${vmid} on ${actualNode}...`);
    const startRes = await this.client.post(`/nodes/${actualNode}/lxc/${vmid}/status/start`);
    await this.waitForTask(actualNode, startRes.data?.data);

    // 5. Poll for DHCP IPv4 address
    let ipAddress = await this.pollLxcIp(actualNode, vmid, 18, 1500);

    // 6. Safety fallback: if DHCP timed out (no DHCP server on VLAN), assign a free non-colliding static IP
    if (!ipAddress && process.env.PROXMOX_STATIC_FALLBACK !== 'false') {
      const staticFallback = await this.allocateFallbackStaticIp();
      if (staticFallback) {
        const staticNet0 = `name=eth0,bridge=${resolvedBridge},${hwaddrPart}ip=${staticFallback.ip}/24,gw=${staticFallback.gateway}`;
        console.warn(
          `[ProxmoxService] CT ${vmid} did not acquire a DHCP IP within timeout. Assigning free pool IP: ${staticFallback.ip}/24 (gw ${staticFallback.gateway})...`
        );
        try {
          await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, { net0: staticNet0 });
          await new Promise((r) => setTimeout(r, 2500));
          ipAddress = (await this.pollLxcIp(actualNode, vmid, 4, 1500)) || staticFallback.ip;
        } catch (staticErr: any) {
          console.warn(`[ProxmoxService] Static IP fallback warning on CT ${vmid}:`, extractProxmoxError(staticErr));
        }
      }
    }

    return {
      vmid,
      node: actualNode,
      ipAddress,
      status: 'RUNNING',
      hostname: safeHostname,
    };
  }

  /**
   * Clone and Provision a Proxmox QEMU Virtual Machine (VM) with cross-node placement & hardware specs
   */
  async provisionVm(
    node: string,
    templateId: number,
    name: string,
    specs: HardwareSpecs
  ): Promise<ProvisionResult> {
    const location = await this.findGuestLocation(templateId);
    if (!location && specs.sourceNode == null) {
      throw new Error(
        `QEMU Template/VM ID ${templateId} was not found in Proxmox cluster (${this.config.baseUrl}, auth=${this.getAuthModeLabel()}).`
      );
    }

    if (location?.type === 'lxc') {
      throw new Error(
        `ID ${templateId} (${location.name || templateId}) on ${location.node} is an LXC container, not a QEMU VM. Change Runtime Type to LXC Container (CT).`
      );
    }

    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = await this.getNextVmId();
    const safeName = name.replace(/[^a-zA-Z0-9-]/g, '-').replace(/-+$/, '').slice(0, 63) || `ctf-vm-${vmid}`;
    const resolvedStorage = await this.resolveStorageForNode(
      targetNode,
      specs.storagePool || this.config.defaultStorage,
      'images'
    );

    console.log(
      `[ProxmoxService] Cloning QEMU VM ${templateId} (on ${sourceNode}) -> VMID ${vmid} target node ${targetNode} (storage: ${resolvedStorage || 'default'})...`
    );

    let actualNode = targetNode;

    // 1. Clone QEMU VM
    if (sourceNode === targetNode) {
      try {
        const clonePayload: Record<string, any> = {
          newid: vmid,
          name: safeName,
          full: 1,
        };
        if (resolvedStorage) clonePayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, clonePayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data);
      } catch (sameErr: any) {
        if (resolvedStorage) {
          console.warn(
            `[ProxmoxService] VM clone with storage='${resolvedStorage}' failed (${extractProxmoxError(sameErr)}). Retrying default storage...`
          );
          const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
            newid: vmid,
            name: safeName,
            full: 1,
          });
          await this.waitForTask(sourceNode, cloneRes.data?.data);
        } else {
          throw new Error(`Proxmox VM clone failed on ${sourceNode}: ${extractProxmoxError(sameErr)}`);
        }
      }
      actualNode = targetNode;
    } else {
      try {
        const crossPayload: Record<string, any> = {
          newid: vmid,
          target: targetNode,
          name: safeName,
          full: 1,
        };
        if (resolvedStorage) crossPayload.storage = resolvedStorage;
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, crossPayload);
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        console.warn(
          `[ProxmoxService] Direct cross-node VM clone ${sourceNode} -> ${targetNode} rejected (${extractProxmoxError(crossCloneErr)}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
          newid: vmid,
          name: safeName,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = {
            target: targetNode,
            'with-local-disks': 1,
          };
          if (resolvedStorage) {
            migPayload.targetstorage = resolvedStorage;
          }
          const migRes = await this.client.post(`/nodes/${sourceNode}/qemu/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] VM offline migration ${sourceNode} -> ${targetNode} failed (${extractProxmoxError(migErr)}); continuing on ${sourceNode}.`
          );
          actualNode = sourceNode;
        }
      }
    }

    // 2. Inspect cloned VM config to safely configure Cores, RAM, Cloud-Init DHCP, and primary Disk
    let vmCfg: Record<string, any> = {};
    try {
      const cfgRes = await this.client.get(`/nodes/${actualNode}/qemu/${vmid}/config`);
      vmCfg = cfgRes.data?.data || {};
    } catch {
      // ignore
    }

    const configPayload: Record<string, any> = {};
    if (specs.cores) configPayload.cores = specs.cores;
    if (specs.memoryMB) configPayload.memory = specs.memoryMB;

    const hasCloudInit = Object.values(vmCfg).some((val) => typeof val === 'string' && val.includes('cloudinit'));
    if (hasCloudInit) {
      configPayload.ipconfig0 = 'ip=dhcp';
    }

    if (Object.keys(configPayload).length > 0) {
      console.log(`[ProxmoxService] Applying hardware config on VM ${vmid} (${actualNode}):`, configPayload);
      try {
        await this.client.put(`/nodes/${actualNode}/qemu/${vmid}/config`, configPayload);
      } catch (cfgErr: any) {
        console.warn(`[ProxmoxService] Config warning on VM ${vmid}:`, extractProxmoxError(cfgErr));
      }
    }

    // 3. Apply Disk Size if larger than cloned template primary disk
    if (specs.diskGB && specs.diskGB > 0) {
      const candidateKeys = [vmCfg.bootdisk, 'scsi0', 'virtio0', 'sata0', 'ide0'].filter(Boolean) as string[];
      const diskKey = candidateKeys.find((k) => typeof vmCfg[k] === 'string' && !vmCfg[k].includes('media=cdrom'));
      if (diskKey) {
        const currentGB = parseDiskSizeGB(vmCfg[diskKey]);
        if (specs.diskGB > currentGB) {
          try {
            console.log(`[ProxmoxService] Resizing VM ${vmid} ${diskKey} from ${currentGB}G to ${specs.diskGB}G`);
            const resizeRes = await this.client.put(`/nodes/${actualNode}/qemu/${vmid}/resize`, {
              disk: diskKey,
              size: `${specs.diskGB}G`,
            });
            if (resizeRes.data?.data) {
              await this.waitForTask(actualNode, resizeRes.data.data);
            }
          } catch (resizeErr: any) {
            console.warn(`[ProxmoxService] VM disk resize skipped on ${vmid}:`, extractProxmoxError(resizeErr));
          }
        }
      }
    }

    // 4. Start the VM
    console.log(`[ProxmoxService] Starting QEMU VM ${vmid} on ${actualNode}...`);
    const startRes = await this.client.post(`/nodes/${actualNode}/qemu/${vmid}/status/start`);
    await this.waitForTask(actualNode, startRes.data?.data);

    // 5. Poll for IP via QEMU Guest Agent
    const ipAddress = await this.pollVmIp(actualNode, vmid);

    return {
      vmid,
      node: actualNode,
      ipAddress,
      status: 'RUNNING',
      hostname: safeName,
    };
  }

  /**
   * Stop and completely purge LXC container and its disks from Proxmox storage
   */
  async destroyLxc(node: string, vmid: number): Promise<void> {
    const location = await this.findGuestLocation(vmid);
    const targetNode = location?.node || node || this.config.defaultNode;
    console.log(`[ProxmoxService] Stopping and purging LXC CT ${vmid} on node ${targetNode}...`);

    try {
      const stopRes = await this.client.post(`/nodes/${targetNode}/lxc/${vmid}/status/stop`);
      await this.waitForTask(targetNode, stopRes.data?.data, 30000);
    } catch {
      // Already stopped or missing
    }

    try {
      const delRes = await this.client.delete(`/nodes/${targetNode}/lxc/${vmid}?purge=1&force=1`);
      if (delRes.data?.data) {
        await this.waitForTask(targetNode, delRes.data.data, 60000);
      }
    } catch (err: any) {
      console.warn(`[ProxmoxService] Delete LXC ${vmid} warning:`, extractProxmoxError(err));
    }
  }

  /**
   * Stop and completely purge QEMU VM and its disks from Proxmox storage
   */
  async destroyVm(node: string, vmid: number): Promise<void> {
    const location = await this.findGuestLocation(vmid);
    const targetNode = location?.node || node || this.config.defaultNode;
    console.log(`[ProxmoxService] Stopping and purging QEMU VM ${vmid} on node ${targetNode}...`);

    try {
      const stopRes = await this.client.post(`/nodes/${targetNode}/qemu/${vmid}/status/stop`);
      await this.waitForTask(targetNode, stopRes.data?.data, 45000);
    } catch {
      // Already stopped or missing
    }

    try {
      const delRes = await this.client.delete(
        `/nodes/${targetNode}/qemu/${vmid}?purge=1&destroy-unreferenced-disks=1`
      );
      if (delRes.data?.data) {
        await this.waitForTask(targetNode, delRes.data.data, 60000);
      }
    } catch (err: any) {
      console.warn(`[ProxmoxService] Delete VM ${vmid} warning:`, extractProxmoxError(err));
    }
  }

  /**
   * Poll LXC network interfaces to retrieve IPv4 address (handles both Proxmox inet & ip-addresses formats)
   */
  async pollLxcIp(
    node: string,
    vmid: number,
    maxAttempts = 18,
    intervalMs = 1500
  ): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, intervalMs));
      try {
        const res = await this.client.get(`/nodes/${node}/lxc/${vmid}/interfaces`);
        const ifaces = res.data?.data;
        if (Array.isArray(ifaces)) {
          for (const iface of ifaces) {
            if (iface.name === 'lo') continue;
            if (iface.inet) {
              const ip = String(iface.inet).split('/')[0].trim();
              if (ip && !ip.startsWith('127.') && !ip.startsWith('169.254.')) {
                return ip;
              }
            }
            if (Array.isArray(iface['ip-addresses'])) {
              for (const addr of iface['ip-addresses']) {
                const ip = addr['ip-address'];
                if (
                  addr['ip-address-type'] === 'ipv4' &&
                  ip &&
                  !ip.startsWith('127.') &&
                  !ip.startsWith('169.254.')
                ) {
                  return ip;
                }
              }
            }
          }
        }
      } catch {
        // Continue polling
      }
    }
    return undefined;
  }

  /**
   * Poll QEMU Guest Agent network interfaces
   */
  async pollVmIp(node: string, vmid: number, maxAttempts = 16): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const res = await this.client.get(`/nodes/${node}/qemu/${vmid}/agent/network-get-interfaces`);
        const result = res.data?.data?.result;
        if (Array.isArray(result)) {
          for (const iface of result) {
            if (iface.name !== 'lo' && Array.isArray(iface['ip-addresses'])) {
              for (const addr of iface['ip-addresses']) {
                const ip = addr['ip-address'];
                if (
                  addr['ip-address-type'] === 'ipv4' &&
                  ip &&
                  !ip.startsWith('127.') &&
                  !ip.startsWith('169.254.')
                ) {
                  return ip;
                }
              }
            }
          }
        }
      } catch {
        // Agent might not be ready yet
      }
    }
    return undefined;
  }

  /**
   * Get resource list / nodes status in Proxmox cluster
   */
  async getClusterNodes(strict = false): Promise<any[]> {
    try {
      const res = await this.client.get('/nodes');
      return res.data?.data || [];
    } catch (err: any) {
      const msg = extractProxmoxError(err);
      console.warn(`[ProxmoxService] Failed to get nodes list (${this.config.baseUrl}):`, msg);
      if (strict) {
        throw new Error(`Proxmox API unreachable/unauthenticated: ${msg}`);
      }
      return [
        { node: 'pms1', status: 'online' },
        { node: 'pms2', status: 'online' },
        { node: 'pms3', status: 'online' },
      ];
    }
  }

  /**
   * Get detailed real-time telemetry per cluster node (CPU, RAM, Disk, active guests).
   * Throws when Proxmox API is unreachable/unauthenticated so Core-Backend sees real error state.
   */
  async getClusterNodeMetrics(): Promise<ProxmoxNodeMetrics[]> {
    const [nodesRaw, resourcesRes] = await Promise.all([
      this.getClusterNodes(true),
      this.client.get('/cluster/resources?type=vm').catch(() => null),
    ]);

    const guests = resourcesRes?.data?.data || [];
    const guestCountByNode = new Map<string, number>();
    for (const g of guests) {
      if (g.node && g.status === 'running' && g.template !== 1) {
        guestCountByNode.set(g.node, (guestCountByNode.get(g.node) || 0) + 1);
      }
    }

    return nodesRaw.map((n: any) => {
      const nodeName = n.node || n.id || 'pms1';
      const maxMemBytes = Number(n.maxmem || 0);
      const usedMemBytes = Number(n.mem || 0);
      const maxDiskBytes = Number(n.maxdisk || 0);
      const usedDiskBytes = Number(n.disk || 0);
      const ramTotalMB = maxMemBytes > 0 ? Math.round(maxMemBytes / (1024 * 1024)) : 16384;
      const ramUsedMB = usedMemBytes > 0 ? Math.round(usedMemBytes / (1024 * 1024)) : 0;
      const diskTotalGB = maxDiskBytes > 0 ? Math.round(maxDiskBytes / (1024 * 1024 * 1024)) : 200;
      const diskUsedGB = usedDiskBytes > 0 ? Math.round(usedDiskBytes / (1024 * 1024 * 1024)) : 0;
      const cpuFrac = typeof n.cpu === 'number' ? n.cpu : 0;

      return {
        node: nodeName,
        status: n.status || 'online',
        cpuPercent: Math.round(cpuFrac * 1000) / 10,
        maxCpu: Number(n.maxcpu || 4),
        ramUsedMB,
        ramTotalMB,
        freeRamMB: Math.max(0, ramTotalMB - ramUsedMB),
        diskUsedGB,
        diskTotalGB,
        freeDiskGB: Math.max(0, diskTotalGB - diskUsedGB),
        activeGuests: guestCountByNode.get(nodeName) || 0,
        uptime: Number(n.uptime || 0),
      };
    });
  }

  /**
   * Auto-discover all available templates and candidate source machines in Proxmox (LXC CTs & QEMU VMs)
   */
  async getTemplates(): Promise<any[]> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const items = res.data?.data || [];
      return items
        .map((t: any) => ({
          vmid: t.vmid,
          name: t.name || `Machine ${t.vmid}`,
          type: t.type === 'lxc' ? 'PROXMOX_CT' : 'PROXMOX_VM',
          node: t.node,
          status: t.status,
          isTemplate: t.template === 1 || t.template === true,
          maxcpu: t.maxcpu || 1,
          maxmemMB: t.maxmem ? Math.round(t.maxmem / (1024 * 1024)) : 1024,
          maxdiskGB: t.maxdisk ? Math.round(t.maxdisk / (1024 * 1024 * 1024)) : 8,
        }))
        .sort((a: any, b: any) => {
          if (a.isTemplate && !b.isTemplate) return -1;
          if (!a.isTemplate && b.isTemplate) return 1;
          return a.vmid - b.vmid;
        });
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to auto-discover templates:', extractProxmoxError(err));
      return [
        {
          vmid: 101,
          name: 'juice-shop-host-A',
          type: 'PROXMOX_CT',
          node: 'pms1',
          status: 'stopped',
          isTemplate: true,
          maxcpu: 1,
          maxmemMB: 1024,
          maxdiskGB: 8,
        },
      ];
    }
  }

  /**
   * Auto-discover all available storages across the Proxmox cluster
   */
  async getStorages(): Promise<any[]> {
    try {
      const res = await this.client.get('/storage');
      const storages = res.data?.data || [];
      return storages.map((s: any) => ({
        storage: s.storage,
        type: s.type,
        content: s.content,
        shared: s.shared === 1,
      }));
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to auto-discover storages:', extractProxmoxError(err));
      return [
        { storage: 'TrueNas', type: 'nfs', shared: true },
        { storage: 'local-lvm', type: 'lvmthin', shared: false },
        { storage: 'local', type: 'dir', shared: false },
      ];
    }
  }
}
