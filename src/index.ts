import express, { Request, Response } from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { ProxmoxService } from './proxmox.service';
import { DockerService } from './docker.service';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5050;

app.use(cors());
app.use(express.json());

// Proxmox Service Instance
const proxmox = new ProxmoxService({
  baseUrl: process.env.PROXMOX_API_URL || 'https://192.168.200.201:8006/api2/json',
  tokenId: process.env.PROXMOX_TOKEN_ID,
  tokenSecret: process.env.PROXMOX_TOKEN_SECRET,
  username: process.env.PROXMOX_USERNAME || 'root@pam',
  password: process.env.PROXMOX_PASSWORD,
  defaultNode: process.env.PROXMOX_DEFAULT_NODE || 'pms1',
  defaultStorage: process.env.PROXMOX_DEFAULT_STORAGE || 'TrueNas',
  defaultBridge: process.env.PROXMOX_DEFAULT_BRIDGE || 'vmbr0',
});

// Docker Service Instance
const docker = new DockerService(process.env.DOCKER_SOCKET || '/var/run/docker.sock');

const ctfDomain = process.env.CTF_DOMAIN || 'ctf.local';
const traefikNetwork = process.env.TRAEFIK_NETWORK || 'traefik_net';

function buildConnectionEndpoints(params: {
  connectionType?: string;
  ipAddress?: string;
  internalPort: number;
  subdomain: string;
  targetNode: string;
}): { hostUrl: string; connectionUrl: string } {
  const { connectionType, ipAddress, internalPort, subdomain, targetNode } = params;
  const targetHost = ipAddress || `${targetNode}.${ctfDomain}`;
  const mode = (connectionType || 'HTTP').toUpperCase();

  if (mode === 'SSH') {
    const sshCmd =
      internalPort && internalPort !== 22
        ? `ssh student@${targetHost} -p ${internalPort}`
        : `ssh student@${targetHost}`;
    return {
      hostUrl: `ssh://${targetHost}:${internalPort || 22}`,
      connectionUrl: sshCmd,
    };
  }

  if (mode === 'TCP') {
    return {
      hostUrl: `tcp://${targetHost}:${internalPort}`,
      connectionUrl: `nc ${targetHost} ${internalPort}`,
    };
  }

  // Default: HTTP (Web)
  const webUrl = ipAddress
    ? `http://${ipAddress}:${internalPort}`
    : `http://${subdomain}.${ctfDomain}`;
  return {
    hostUrl: webUrl,
    connectionUrl: webUrl,
  };
}

app.get('/health', (_req: Request, res: Response) => {
  res.status(200).json({ status: 'ok', service: 'challenge-host-orchestrator' });
});

/**
 * Get Proxmox Cluster Nodes (pms1, pms2, pms3)
 */
app.get('/api/nodes', async (_req: Request, res: Response) => {
  try {
    const nodes = await proxmox.getClusterNodes();
    res.status(200).json(nodes);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch cluster nodes', details: err?.message });
  }
});

/**
 * Get detailed Proxmox Cluster Node Metrics (CPU %, Free RAM, Disk, Active Guests)
 * Used by Core-Backend's placement engine to pre-determine best node per user
 */
app.get('/api/nodes/metrics', async (_req: Request, res: Response) => {
  try {
    const metrics = await proxmox.getClusterNodeMetrics();
    res.status(200).json(metrics);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch cluster node metrics', details: err?.message });
  }
});

/**
 * Auto-discover Templates available in Proxmox (LXC / QEMU)
 */
app.get('/api/templates', async (_req: Request, res: Response) => {
  try {
    const templates = await proxmox.getTemplates();
    res.status(200).json(templates);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox templates', details: err?.message });
  }
});

/**
 * Auto-discover Storages available in Proxmox
 */
app.get('/api/storages', async (_req: Request, res: Response) => {
  try {
    const storages = await proxmox.getStorages();
    res.status(200).json(storages);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox storages', details: err?.message });
  }
});

/**
 * Main Provisioning Endpoint:
 * ChallengeHoste provisions instances in Proxmox VE (pms1, pms2, pms3) or Docker!
 */
app.post('/api/provision', async (req: Request, res: Response) => {
  try {
    const { username, challenge } = req.body;

    if (!challenge) {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = challenge.runtimeType || 'PROXMOX_CT';
    const targetNode = challenge.proxmoxNode || process.env.PROXMOX_DEFAULT_NODE || 'pms1';
    const templateId = challenge.templateId ? parseInt(challenge.templateId, 10) : 101;
    const randomSuffix = Math.random().toString(36).substring(2, 6);
    const rawSubdomain = `${username || 'user'}-${(challenge.slug || challenge.id).slice(0, 8)}-${randomSuffix}`
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-');
    const containerName = `ctf-${rawSubdomain}`;

    console.log(
      `[ChallengeHoste] Provisioning request for ${username} (Runtime: ${runtimeType}, TargetNode: ${targetNode}, Template: ${templateId})...`
    );

    // ==========================================
    // 1. PROXMOX LXC CONTAINER PROVISIONING
    // ==========================================
    if (runtimeType === 'PROXMOX_CT') {
      try {
        const result = await proxmox.provisionLxc(targetNode, templateId, containerName, {
          cores: challenge.cpuCores || 1,
          memoryMB: challenge.ramMB || 1024,
          diskGB: challenge.diskGB || 8,
          storagePool: challenge.storagePool || 'local-lvm',
          sourceNode: challenge.templateNode || undefined,
        });

        const internalPort = challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 3000);
        const { hostUrl, connectionUrl } = buildConnectionEndpoints({
          connectionType: challenge.connectionType,
          ipAddress: result.ipAddress,
          internalPort,
          subdomain: rawSubdomain,
          targetNode: result.node,
        });

        res.status(200).json({
          success: true,
          runtimeType: 'PROXMOX_CT',
          vmid: result.vmid,
          proxmoxNode: result.node,
          ipAddress: result.ipAddress || null,
          hostUrl,
          connectionUrl,
          containerId: `ct-${result.node}-${result.vmid}`,
          containerName,
          subdomain: rawSubdomain,
          internalPort,
        });
        return;
      } catch (proxmoxErr: any) {
        const isAuthOrConfig =
          proxmoxErr?.response?.status === 401 ||
          proxmoxErr?.response?.status === 403 ||
          proxmoxErr?.message?.includes('authentication') ||
          proxmoxErr?.message?.includes('401') ||
          proxmoxErr?.message?.includes('403') ||
          proxmoxErr?.message?.includes('ECONNREFUSED') ||
          proxmoxErr?.message?.includes('ETIMEDOUT');

        if (isAuthOrConfig && challenge.dockerImage) {
          console.warn(
            `[ChallengeHoste] PROXMOX_CT provisioning failed (${proxmoxErr?.message}) — Proxmox not reachable/authenticated. Falling back to Docker...`
          );
          // Fall through to Docker block below
        } else {
          throw proxmoxErr;
        }
      }
    }

    // ==========================================
    // 2. PROXMOX QEMU VM PROVISIONING
    // ==========================================
    if (runtimeType === 'PROXMOX_VM') {
      try {
        const result = await proxmox.provisionVm(targetNode, templateId, containerName, {
          cores: challenge.cpuCores || 2,
          memoryMB: challenge.ramMB || 2048,
          diskGB: challenge.diskGB || 20,
          storagePool: challenge.storagePool || 'local-lvm',
          sourceNode: challenge.templateNode || undefined,
        });

        const internalPort = challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 80);
        const { hostUrl, connectionUrl } = buildConnectionEndpoints({
          connectionType: challenge.connectionType,
          ipAddress: result.ipAddress,
          internalPort,
          subdomain: rawSubdomain,
          targetNode: result.node,
        });

        res.status(200).json({
          success: true,
          runtimeType: 'PROXMOX_VM',
          vmid: result.vmid,
          proxmoxNode: result.node,
          ipAddress: result.ipAddress || null,
          hostUrl,
          connectionUrl,
          containerId: `vm-${result.node}-${result.vmid}`,
          containerName,
          subdomain: rawSubdomain,
          internalPort,
        });
        return;
      } catch (proxmoxErr: any) {
        const isAuthOrConfig =
          proxmoxErr?.response?.status === 401 ||
          proxmoxErr?.response?.status === 403 ||
          proxmoxErr?.message?.includes('401') ||
          proxmoxErr?.message?.includes('403') ||
          proxmoxErr?.message?.includes('ECONNREFUSED') ||
          proxmoxErr?.message?.includes('ETIMEDOUT');

        if (isAuthOrConfig && challenge.dockerImage) {
          console.warn(
            `[ChallengeHoste] PROXMOX_VM provisioning failed (${proxmoxErr?.message}) — Falling back to Docker...`
          );
          // Fall through to Docker block below
        } else {
          throw proxmoxErr;
        }
      }
    }

    // ==========================================
    // 3. DOCKER PROVISIONING
    // (also used as fallback when PROXMOX_CT/VM auth fails and dockerImage is set)
    // ==========================================
    const internalPort = challenge.internalPort || 3000;
    const dockerResult = await docker.spawnContainer({
      image: challenge.dockerImage || 'bkimminich/juice-shop:v16.0.0',
      containerName,
      internalPort,
      subdomain: rawSubdomain,
      ctfDomain,
      traefikNetwork,
      memoryLimitMB: challenge.ramMB || 512,
      cpuQuota: (challenge.cpuCores || 1) * 50000,
    });

    res.status(200).json({
      success: true,
      runtimeType: 'DOCKER',
      vmid: null,
      proxmoxNode: null,
      ipAddress: '192.168.200.15',
      hostUrl: dockerResult.hostUrl,
      connectionUrl: dockerResult.hostUrl,
      containerId: dockerResult.containerId,
      containerName,
      subdomain: rawSubdomain,
      internalPort,
    });
  } catch (err: any) {
    console.error('[ChallengeHoste] Provisioning error:', err?.message || err);
    res.status(500).json({
      error: 'Provisioning failed on ChallengeHoste / Proxmox',
      details: err?.response?.data || err?.message || String(err),
    });
  }
});

/**
 * Main Deprovisioning Endpoint:
 * ChallengeHoste stops & purges VM / CT (including disks) in Proxmox or removes Docker container
 */
app.post('/api/deprovision', async (req: Request, res: Response) => {
  try {
    const { vmid, proxmoxNode, runtimeType, containerId, containerName } = req.body;

    console.log(
      `[ChallengeHoste] Deprovisioning request (VMID: ${vmid}, Node: ${proxmoxNode}, Type: ${runtimeType})...`
    );

    if (vmid && (runtimeType === 'PROXMOX_CT' || String(containerId).startsWith('ct-'))) {
      await proxmox.destroyLxc(proxmoxNode || 'pms1', parseInt(vmid, 10));
    } else if (vmid && (runtimeType === 'PROXMOX_VM' || String(containerId).startsWith('vm-'))) {
      await proxmox.destroyVm(proxmoxNode || 'pms1', parseInt(vmid, 10));
    } else if (containerId || containerName) {
      await docker.destroyContainer(containerId || containerName);
    }

    res.status(200).json({ success: true, message: 'Instance deprovisioned and purged from disk' });
  } catch (err: any) {
    console.error('[ChallengeHoste] Deprovision error:', err?.message || err);
    res.status(500).json({ error: 'Failed to deprovision instance', details: err?.message });
  }
});

app.listen(PORT, () => {
  console.log(`🚀 [ChallengeHoste Orchestrator] Running on port ${PORT}`);
});
