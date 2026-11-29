import axios, { AxiosInstance } from 'axios';
import https from 'https';

export interface ProxmoxConfig {
  baseUrl: string; // e.g. https://192.168.200.201:8006/api2/json
  tokenId?: string; // e.g. root@pam!ctf or CTFAdmin@harryfultz.local!ctf
  tokenSecret?: string;
  username?: string;
  password?: string;
  defaultNode: string; // e.g. pms1
  defaultStorage: string; // e.g. local-lvm
  defaultBridge: string; // e.g. vmbr0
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

export class ProxmoxService {
  private client: AxiosInstance;
  private config: ProxmoxConfig;
  private ticket?: string;
  private csrfToken?: string;
  private ticketExpiresAt = 0;

  constructor(config: ProxmoxConfig) {
    this.config = config;
    this.client = axios.create({
      baseURL: config.baseUrl.replace(/\/+$/, ''),
      timeout: 30000,
      httpsAgent: new https.Agent({ rejectUnauthorized: false }), // Accept self-signed Proxmox certs
    });

    // Interceptor for Token or Ticket Authorization
    this.client.interceptors.request.use(async (req) => {
      if (this.config.tokenId && this.config.tokenSecret && this.config.tokenSecret.trim().length > 0) {
        req.headers['Authorization'] = `PVEAPIToken=${this.config.tokenId}=${this.config.tokenSecret}`;
      } else if (this.config.password) {
        await this.ensureTicket();
        if (this.ticket) {
          req.headers['Cookie'] = `PVEAuthCookie=${this.ticket}`;
        }
        if (this.csrfToken && req.method?.toLowerCase() !== 'get') {
          req.headers['CSRFPreventionToken'] = this.csrfToken;
        }
      }
      return req;
    });
  }

  private async ensureTicket(): Promise<void> {
    if (this.ticket && Date.now() < this.ticketExpiresAt) {
      return;
    }
    try {
      const res = await axios.post(
        `${this.config.baseUrl.replace(/\/+$/, '')}/access/ticket`,
        {
          username: this.config.username,
          password: this.config.password,
        },
        {
          httpsAgent: new https.Agent({ rejectUnauthorized: false }),
        }
      );
      this.ticket = res.data.data.ticket;
      this.csrfToken = res.data.data.CSRFPreventionToken;
      this.ticketExpiresAt = Date.now() + 90 * 60 * 1000;
    } catch (err: any) {
      console.error('[ProxmoxService] Failed to authenticate with ticket:', err?.message || err);
      throw new Error(`Proxmox authentication failed: ${err?.message || err}`);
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

    // Proxmox embeds the executing node inside UPID:<node>:...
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
   * Resolve which cluster node currently owns a given VMID/CTID.
   */
  async findGuestLocation(vmid: number): Promise<{ node: string; type: 'lxc' | 'qemu' } | null> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const items = res.data?.data || [];
      const found = items.find((item: any) => Number(item.vmid) === Number(vmid));
      if (found && found.node) {
        return {
          node: String(found.node),
          type: found.type === 'qemu' ? 'qemu' : 'lxc',
        };
      }
    } catch (err: any) {
      console.warn(`[ProxmoxService] findGuestLocation(${vmid}) failed:`, err?.message || err);
    }
    return null;
  }

  /**
   * Get next available VMID in the Proxmox cluster (starting at >= 300 if cluster/nextid returns low IDs).
   */
  async getNextVmId(): Promise<number> {
    try {
      const res = await this.client.get('/cluster/resources?type=vm');
      const vms = res.data?.data || [];
      const usedIds = new Set<number>(vms.map((v: any) => parseInt(v.vmid, 10)));

      // Reserve >= 300 for dynamic student instances so static infra/templates (100-299) stay untouched
      let candidate = 300;
      while (usedIds.has(candidate)) {
        candidate++;
      }
      return candidate;
    } catch (clusterErr) {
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
    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = await this.getNextVmId();
    const storage = specs.storagePool || this.config.defaultStorage;

    console.log(
      `[ProxmoxService] Cloning LXC CT ${templateId} (on ${sourceNode}) -> VMID ${vmid} target node ${targetNode} (storage: ${storage})...`
    );

    let actualNode = targetNode;

    // 1. Clone LXC (support cross-node via target param or clone + offline migrate fallback)
    if (sourceNode === targetNode) {
      const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
        newid: vmid,
        hostname,
        storage,
        full: 1,
      });
      await this.waitForTask(sourceNode, cloneRes.data?.data);
      actualNode = targetNode;
    } else {
      try {
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
          newid: vmid,
          target: targetNode,
          hostname,
          storage,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        console.warn(
          `[ProxmoxService] Direct cross-node LXC clone to ${targetNode} rejected (${crossCloneErr?.response?.data?.errors || crossCloneErr?.message}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/lxc/${templateId}/clone`, {
          newid: vmid,
          hostname,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = { target: targetNode };
          if (storage) {
            migPayload['target-storage'] = storage;
          }
          const migRes = await this.client.post(`/nodes/${sourceNode}/lxc/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] LXC offline migration ${sourceNode} -> ${targetNode} failed (${migErr?.message}); continuing on ${sourceNode}.`
          );
          actualNode = sourceNode;
        }
      }
    }

    // 2. Configure Hardware Specifications (CPU Cores, RAM, Swap) and DHCP network
    const configPayload: Record<string, any> = {};
    if (specs.cores) configPayload.cores = specs.cores;
    if (specs.memoryMB) configPayload.memory = specs.memoryMB;
    if (specs.swapMB !== undefined) configPayload.swap = specs.swapMB;
    configPayload.net0 = `name=eth0,bridge=${this.config.defaultBridge || 'vmbr0'},ip=dhcp`;

    if (Object.keys(configPayload).length > 0) {
      console.log(`[ProxmoxService] Applying hardware & DHCP config on CT ${vmid} (${actualNode}):`, configPayload);
      try {
        await this.client.put(`/nodes/${actualNode}/lxc/${vmid}/config`, configPayload);
      } catch (cfgErr: any) {
        console.warn(`[ProxmoxService] Config warning on CT ${vmid}:`, cfgErr?.response?.data || cfgErr?.message);
      }
    }

    // 3. Apply Disk Size if larger than cloned template disk
    if (specs.diskGB && specs.diskGB > 0) {
      try {
        const cfgRes = await this.client.get(`/nodes/${actualNode}/lxc/${vmid}/config`);
        const currentGB = parseDiskSizeGB(cfgRes.data?.data?.rootfs);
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
        console.warn(`[ProxmoxService] LXC disk resize skipped on ${vmid}:`, resizeErr?.response?.data || resizeErr?.message);
      }
    }

    // 4. Start the container
    console.log(`[ProxmoxService] Starting LXC CT ${vmid} on ${actualNode}...`);
    const startRes = await this.client.post(`/nodes/${actualNode}/lxc/${vmid}/status/start`);
    await this.waitForTask(actualNode, startRes.data?.data);

    // 5. Poll for DHCP IPv4 address
    const ipAddress = await this.pollLxcIp(actualNode, vmid);

    return {
      vmid,
      node: actualNode,
      ipAddress,
      status: 'RUNNING',
      hostname,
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
    const sourceNode = specs.sourceNode || location?.node || node || this.config.defaultNode;
    const targetNode = node && node !== 'AUTO' ? node : sourceNode;
    const vmid = await this.getNextVmId();
    const storage = specs.storagePool || this.config.defaultStorage;

    console.log(
      `[ProxmoxService] Cloning QEMU VM ${templateId} (on ${sourceNode}) -> VMID ${vmid} target node ${targetNode} (storage: ${storage})...`
    );

    let actualNode = targetNode;

    // 1. Clone QEMU VM
    if (sourceNode === targetNode) {
      const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
        newid: vmid,
        name,
        storage,
        full: 1,
      });
      await this.waitForTask(sourceNode, cloneRes.data?.data);
      actualNode = targetNode;
    } else {
      try {
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
          newid: vmid,
          target: targetNode,
          name,
          storage,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = targetNode;
      } catch (crossCloneErr: any) {
        console.warn(
          `[ProxmoxService] Direct cross-node VM clone to ${targetNode} rejected (${crossCloneErr?.message}). Cloning on ${sourceNode} and migrating...`
        );
        const cloneRes = await this.client.post(`/nodes/${sourceNode}/qemu/${templateId}/clone`, {
          newid: vmid,
          name,
          full: 1,
        });
        await this.waitForTask(sourceNode, cloneRes.data?.data);
        actualNode = sourceNode;

        try {
          const migPayload: Record<string, any> = {
            target: targetNode,
            'with-local-disks': 1,
          };
          if (storage) {
            migPayload.targetstorage = storage;
          }
          const migRes = await this.client.post(`/nodes/${sourceNode}/qemu/${vmid}/migrate`, migPayload);
          await this.waitForTask(sourceNode, migRes.data?.data);
          actualNode = targetNode;
        } catch (migErr: any) {
          console.warn(
            `[ProxmoxService] VM offline migration ${sourceNode} -> ${targetNode} failed (${migErr?.message}); continuing on ${sourceNode}.`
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

    // Only apply cloud-init ipconfig0 if a cloudinit drive is attached on the VM template
    const hasCloudInit = Object.values(vmCfg).some((val) => typeof val === 'string' && val.includes('cloudinit'));
    if (hasCloudInit) {
      configPayload.ipconfig0 = 'ip=dhcp';
    }

    if (Object.keys(configPayload).length > 0) {
      console.log(`[ProxmoxService] Applying hardware config on VM ${vmid} (${actualNode}):`, configPayload);
      try {
        await this.client.put(`/nodes/${actualNode}/qemu/${vmid}/config`, configPayload);
      } catch (cfgErr: any) {
        console.warn(`[ProxmoxService] Config warning on VM ${vmid}:`, cfgErr?.response?.data || cfgErr?.message);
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
            console.warn(`[ProxmoxService] VM disk resize skipped on ${vmid}:`, resizeErr?.response?.data || resizeErr?.message);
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
      hostname: name,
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
      console.warn(`[ProxmoxService] Delete LXC ${vmid} warning:`, err?.response?.data || err?.message);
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
      console.warn(`[ProxmoxService] Delete VM ${vmid} warning:`, err?.response?.data || err?.message);
    }
  }

  /**
   * Poll LXC network interfaces to retrieve IPv4 address (prefers non-loopback, non-link-local IPv4)
   */
  async pollLxcIp(node: string, vmid: number, maxAttempts = 15): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      try {
        const res = await this.client.get(`/nodes/${node}/lxc/${vmid}/interfaces`);
        const ifaces = res.data.data;
        if (Array.isArray(ifaces)) {
          for (const iface of ifaces) {
            if (iface.name !== 'lo' && iface.inet) {
              const ip = String(iface.inet).split('/')[0].trim();
              if (ip && !ip.startsWith('127.') && !ip.startsWith('169.254.')) {
                return ip;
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
  async pollVmIp(node: string, vmid: number, maxAttempts = 15): Promise<string | undefined> {
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const res = await this.client.get(`/nodes/${node}/qemu/${vmid}/agent/network-get-interfaces`);
        const result = res.data.data?.result;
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
  async getClusterNodes(): Promise<any[]> {
    try {
      const res = await this.client.get('/nodes');
      return res.data.data || [];
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to get nodes list:', err?.message || err);
      return [
        { node: 'pms1', status: 'online' },
        { node: 'pms2', status: 'online' },
        { node: 'pms3', status: 'online' },
      ];
    }
  }

  /**
   * Get detailed real-time telemetry per cluster node (CPU, RAM, Disk, active guests)
   */
  async getClusterNodeMetrics(): Promise<ProxmoxNodeMetrics[]> {
    const [nodesRaw, resourcesRes] = await Promise.all([
      this.getClusterNodes(),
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
      const templates = items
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
      return templates;
    } catch (err: any) {
      console.warn('[ProxmoxService] Failed to auto-discover templates:', err?.message || err);
      return [
        {
          vmid: 101,
          name: 'juice-shop-host-A',
          type: 'PROXMOX_CT',
          node: 'pms1',
          status: 'running',
          isTemplate: false,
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
      console.warn('[ProxmoxService] Failed to auto-discover storages:', err?.message || err);
      return [
        { storage: 'TrueNas', type: 'nfs', shared: true },
        { storage: 'local-lvm', type: 'lvmthin', shared: false },
        { storage: 'local', type: 'dir', shared: false },
      ];
    }
  }
}
