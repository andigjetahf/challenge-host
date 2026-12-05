import express, { NextFunction, Request, Response } from 'express';
import dotenv from 'dotenv';
import { randomUUID, timingSafeEqual } from 'crypto';
import { ProxmoxService, ProvisionResult } from './proxmox.service';
import { DockerService } from './docker.service';
import { waitForServiceReady } from './readiness';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5050;
const CHALLENGE_HOST_SECRET = process.env.CHALLENGE_HOST_SECRET?.trim() || '';

if (!CHALLENGE_HOST_SECRET) {
  console.warn(
    '[SECURITY_AUDIT] CHALLENGE_HOST_SECRET is not set — all /api/* requests will be rejected until configured.'
  );
}

app.use(express.json());

function constantTimeSecretMatch(provided: string, expected: string): boolean {
  const bufA = Buffer.from(provided, 'utf8');
  const bufB = Buffer.from(expected, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

app.use('/api', (req: Request, res: Response, next: NextFunction) => {
  if (!CHALLENGE_HOST_SECRET) {
    res.status(503).json({ error: 'ChallengeHost internal authentication secret is not configured' });
    return;
  }

  const headerVal = req.headers['x-internal-secret'];
  const provided = typeof headerVal === 'string' ? headerVal.trim() : '';

  if (!provided) {
    console.warn(
      `[SECURITY_AUDIT] ${JSON.stringify({
        timestamp: new Date().toISOString(),
        event: 'CHALLENGE_HOST_MISSING_SECRET',
        path: req.originalUrl,
        method: req.method,
        ip: req.ip,
      })}`
    );
    res.status(401).json({ error: 'Missing internal authentication secret' });
    return;
  }

  if (!constantTimeSecretMatch(provided, CHALLENGE_HOST_SECRET)) {
    console.warn(
      `[SECURITY_AUDIT] ${JSON.stringify({
        timestamp: new Date().toISOString(),
        event: 'CHALLENGE_HOST_INVALID_SECRET',
        path: req.originalUrl,
        method: req.method,
        ip: req.ip,
      })}`
    );
    res.status(403).json({ error: 'Invalid internal authentication secret' });
    return;
  }

  next();
});

// Proxmox Service Instance
const proxmox = new ProxmoxService({
  baseUrl: process.env.PROXMOX_API_URL || 'https://192.168.200.201:8006/api2/json',
  tokenId: process.env.PROXMOX_TOKEN_ID,
  tokenSecret: process.env.PROXMOX_TOKEN_SECRET,
  username: process.env.PROXMOX_USERNAME || 'root@pam',
  password: process.env.PROXMOX_PASSWORD,
  defaultNode: process.env.PROXMOX_DEFAULT_NODE || 'pms1',
  defaultStorage: process.env.PROXMOX_DEFAULT_STORAGE || 'TrueNas',
  defaultBridge: process.env.PROXMOX_DEFAULT_BRIDGE || 'localnetwork',
});

// Docker Service Instance
const docker = new DockerService(process.env.DOCKER_SOCKET || '/var/run/docker.sock');

const ctfDomain = process.env.CTF_DOMAIN || 'ctf.local';
const traefikNetwork = process.env.TRAEFIK_NETWORK || 'traefik_net';

interface ProvisionJob {
  jobId: string;
  status: 'PROVISIONING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  stage: string;
  runtimeType: string;
  vmid: number;
  proxmoxNode: string;
  containerId: string;
  containerName: string;
  subdomain: string;
  internalPort: number;
  cancelled: boolean;
  createdAt: number;
  updatedAt: number;
  error?: string;
  result?: {
    success: boolean;
    runtimeType: string;
    vmid: number;
    proxmoxNode: string;
    ipAddress: string | null;
    hostUrl: string;
    connectionUrl: string;
    containerId: string;
    containerName: string;
    subdomain: string;
    internalPort: number;
    haEnabled: boolean;
    haError?: string | null;
  };
}

const provisionJobs = new Map<string, ProvisionJob>();
const reservedVmIds = new Set<number>();

// Periodically prune finished jobs older than 4 hours
setInterval(() => {
  const cutoff = Date.now() - 4 * 60 * 60 * 1000;
  for (const [id, job] of provisionJobs.entries()) {
    if (job.status !== 'PROVISIONING' && job.updatedAt < cutoff) {
      provisionJobs.delete(id);
    }
  }
}, 15 * 60 * 1000);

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

  const webUrl = ipAddress
    ? `http://${ipAddress}:${internalPort}`
    : `http://${subdomain}.${ctfDomain}`;
  return {
    hostUrl: webUrl,
    connectionUrl: webUrl,
  };
}

function buildSubdomainAndName(username: string | undefined, challenge: any) {
  const randomSuffix = Math.random().toString(36).substring(2, 6);
  const rawSubdomain = `${username || 'user'}-${(challenge.slug || challenge.id).slice(0, 8)}-${randomSuffix}`
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-');
  const containerName = `ctf-${rawSubdomain}`;
  return { rawSubdomain, containerName };
}

function formatProxmoxProvisionPayload(
  runtimeType: string,
  result: ProvisionResult,
  challenge: any,
  rawSubdomain: string,
  containerName: string
) {
  const defaultPort = runtimeType === 'PROXMOX_VM' ? 80 : 3000;
  const internalPort =
    challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : defaultPort);
  const { hostUrl, connectionUrl } = buildConnectionEndpoints({
    connectionType: challenge.connectionType,
    ipAddress: result.ipAddress,
    internalPort,
    subdomain: rawSubdomain,
    targetNode: result.node,
  });

  const prefix = runtimeType === 'PROXMOX_VM' ? 'vm' : 'ct';
  return {
    success: true,
    runtimeType,
    vmid: result.vmid,
    proxmoxNode: result.node,
    ipAddress: result.ipAddress || null,
    hostUrl,
    connectionUrl,
    containerId: `${prefix}-${result.node}-${result.vmid}`,
    containerName,
    subdomain: rawSubdomain,
    internalPort,
    haEnabled: Boolean(result.haEnabled),
    haError: result.haError ?? null,
  };
}

app.get('/health', async (_req: Request, res: Response) => {
  const diag = await proxmox.getDiagnosticStatus();
  res.status(200).json({
    status: 'ok',
    service: 'challenge-host-orchestrator',
    proxmoxConnected: diag.connected,
    authMode: diag.authMode,
    proxmoxError: diag.error,
    activeJobs: Array.from(provisionJobs.values()).filter((j) => j.status === 'PROVISIONING').length,
  });
});

app.get('/api/diagnostic', async (_req: Request, res: Response) => {
  const diag = await proxmox.getDiagnosticStatus();
  res.status(diag.connected ? 200 : 502).json(diag);
});

app.get('/api/nodes', async (_req: Request, res: Response) => {
  try {
    const nodes = await proxmox.getClusterNodes(true);
    res.status(200).json(nodes);
  } catch (err: any) {
    res.status(502).json({ error: 'Failed to fetch cluster nodes from Proxmox', details: err?.message });
  }
});

app.get('/api/nodes/metrics', async (_req: Request, res: Response) => {
  try {
    const metrics = await proxmox.getClusterNodeMetrics();
    res.status(200).json(metrics);
  } catch (err: any) {
    res.status(502).json({
      error: 'Failed to fetch live Proxmox cluster metrics',
      details: err?.message,
      authMode: proxmox.getAuthModeLabel(),
    });
  }
});

app.get('/api/templates', async (_req: Request, res: Response) => {
  try {
    const templates = await proxmox.getTemplates();
    res.status(200).json(templates);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox templates', details: err?.message });
  }
});

app.get('/api/storages', async (_req: Request, res: Response) => {
  try {
    const storages = await proxmox.getStorages();
    res.status(200).json(storages);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to fetch Proxmox storages', details: err?.message });
  }
});

/**
 * ASYNC PROVISIONING START (Recommended for Proxmox CT / VM on slow servers):
 * Allocates VMID + validates template immediately, launches clone -> hardware -> start -> HA -> IP
 * in background (up to 60 minutes), and returns HTTP 202 with jobId immediately so Core-Backend & UI
 * never hit HTTP 500 timeouts.
 */
app.post('/api/provision/async', async (req: Request, res: Response) => {
  try {
    const { username, challenge, envVars } = req.body;
    if (!challenge) {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = challenge.runtimeType || 'PROXMOX_CT';
    if (runtimeType !== 'PROXMOX_CT' && runtimeType !== 'PROXMOX_VM') {
      res.status(400).json({ error: 'Async Proxmox provisioning is only for PROXMOX_CT or PROXMOX_VM' });
      return;
    }

    const requestedNode = challenge.proxmoxNode || process.env.PROXMOX_DEFAULT_NODE || 'pms1';
    const templateId = challenge.templateId ? parseInt(challenge.templateId, 10) : 101;
    const expectedType = runtimeType === 'PROXMOX_VM' ? 'qemu' : 'lxc';

    const prep = await proxmox.prepareProvisionTarget(
      requestedNode,
      templateId,
      expectedType,
      reservedVmIds
    );
    reservedVmIds.add(prep.vmid);

    const { rawSubdomain, containerName } = buildSubdomainAndName(username, challenge);
    const defaultPort = runtimeType === 'PROXMOX_VM' ? 80 : 3000;
    const internalPort =
      challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : defaultPort);
    const prefix = expectedType === 'qemu' ? 'vm' : 'ct';
    const jobId = randomUUID();

    const job: ProvisionJob = {
      jobId,
      status: 'PROVISIONING',
      stage: `1/6 Duke filluar klonimin e Template ${templateId} (${prep.sourceNode}) -> VMID ${prep.vmid} në ${prep.targetNode}...`,
      runtimeType,
      vmid: prep.vmid,
      proxmoxNode: prep.targetNode,
      containerId: `${prefix}-${prep.targetNode}-${prep.vmid}`,
      containerName,
      subdomain: rawSubdomain,
      internalPort,
      cancelled: false,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
    provisionJobs.set(jobId, job);

    // Fire background Proxmox orchestration (no HTTP timeout limit!)
    (async () => {
      try {
        const specs = {
          cores: challenge.cpuCores || (expectedType === 'qemu' ? 2 : 1),
          memoryMB: challenge.ramMB || (expectedType === 'qemu' ? 2048 : 1024),
          diskGB: challenge.diskGB || (expectedType === 'qemu' ? 20 : 8),
          storagePool: challenge.storagePool || 'local-lvm',
          sourceNode: challenge.templateNode || prep.sourceNode,
          enableHa: true,
          internalPort,
          connectionType: challenge.connectionType || 'HTTP',
          envVars: envVars && typeof envVars === 'object' ? envVars : undefined,
          onProgress: (stageMsg: string) => {
            job.stage = stageMsg;
            job.updatedAt = Date.now();
          },
        };

        const provResult =
          expectedType === 'qemu'
            ? await proxmox.provisionVm(
                prep.targetNode,
                templateId,
                containerName,
                specs,
                prep.vmid,
                () => job.cancelled
              )
            : await proxmox.provisionLxc(
                prep.targetNode,
                templateId,
                containerName,
                specs,
                prep.vmid,
                () => job.cancelled
              );

        if (job.cancelled) {
          if (expectedType === 'qemu') {
            await proxmox.destroyVm(provResult.node, provResult.vmid).catch(() => null);
          } else {
            await proxmox.destroyLxc(provResult.node, provResult.vmid).catch(() => null);
          }
          job.status = 'CANCELLED';
          job.updatedAt = Date.now();
          return;
        }

        const formatted = formatProxmoxProvisionPayload(
          runtimeType,
          provResult,
          challenge,
          rawSubdomain,
          containerName
        );
        job.proxmoxNode = formatted.proxmoxNode;
        job.containerId = formatted.containerId;
        job.internalPort = formatted.internalPort;
        job.result = formatted;
        job.status = 'COMPLETED';
        job.stage = formatted.haEnabled
          ? `6/6 Online! Makina VMID ${formatted.vmid} u startua dhe u aktivizua në HA.`
          : `6/6 Online! Makina VMID ${formatted.vmid} u startua.`;
        job.updatedAt = Date.now();
      } catch (err: any) {
        const detail =
          err?.response?.data?.errors
            ? JSON.stringify(err.response.data.errors)
            : err?.response?.data || err?.message || String(err);

        if (job.cancelled) {
          job.status = 'CANCELLED';
        } else {
          job.status = 'FAILED';
          job.error = typeof detail === 'string' ? detail : JSON.stringify(detail);
        }
        job.updatedAt = Date.now();
        console.error(`[ChallengeHoste] Async job ${jobId} failed/cancelled:`, job.error || 'cancelled');

        // Clean up any half-cloned guest if cancelled or failed after creation
        try {
          const exists = await proxmox.findGuestLocation(prep.vmid);
          if (exists) {
            if (exists.type === 'qemu') {
              await proxmox.destroyVm(exists.node, prep.vmid);
            } else {
              await proxmox.destroyLxc(exists.node, prep.vmid);
            }
          }
        } catch {
          // ignore cleanup failure
        }
      } finally {
        reservedVmIds.delete(prep.vmid);
      }
    })();

    res.status(202).json({
      accepted: true,
      jobId: job.jobId,
      status: job.status,
      stage: job.stage,
      runtimeType: job.runtimeType,
      vmid: job.vmid,
      proxmoxNode: job.proxmoxNode,
      containerId: job.containerId,
      containerName: job.containerName,
      subdomain: job.subdomain,
      internalPort: job.internalPort,
    });
  } catch (err: any) {
    const rawDetail =
      err?.response?.data?.errors
        ? JSON.stringify(err.response.data.errors)
        : err?.response?.data || err?.message || String(err);
    console.error('[ChallengeHoste] Async provision init error:', rawDetail);
    res.status(500).json({
      error: 'Failed to initiate Proxmox provisioning',
      details: typeof rawDetail === 'string' ? rawDetail : JSON.stringify(rawDetail),
      authMode: proxmox.getAuthModeLabel(),
    });
  }
});

/**
 * Poll status of an async provisioning job
 */
app.get('/api/provision/jobs/:jobId', (req: Request, res: Response) => {
  const job = provisionJobs.get(req.params.jobId);
  if (!job) {
    res.status(404).json({ error: 'Provisioning job not found' });
    return;
  }
  res.status(200).json(job);
});

/**
 * Cancel an in-progress provisioning job
 */
app.post('/api/provision/cancel/:jobId', (req: Request, res: Response) => {
  const job = provisionJobs.get(req.params.jobId);
  if (!job) {
    res.status(404).json({ error: 'Provisioning job not found' });
    return;
  }
  job.cancelled = true;
  job.stage = 'Duke anuluar krijimin e makinës...';
  job.updatedAt = Date.now();
  res.status(200).json({ success: true, jobId: job.jobId });
});

/**
 * Inspect live Proxmox guest status (recover if ChallengeHoste/Core-Backend restarted during clone)
 */
app.get('/api/guests/:vmid/status', async (req: Request, res: Response) => {
  try {
    const vmid = parseInt(req.params.vmid, 10);
    if (isNaN(vmid)) {
      res.status(400).json({ error: 'Invalid VMID' });
      return;
    }
    const state = await proxmox.inspectGuestRuntimeState(vmid);
    res.status(200).json(state);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to inspect guest status', details: err?.message });
  }
});

/**
 * Ensure an existing Proxmox guest (e.g. finished slow clone) is Started & HA-enabled and return IP
 */
app.post('/api/guests/:vmid/ensure-start-ha', async (req: Request, res: Response) => {
  try {
    const vmid = parseInt(req.params.vmid, 10);
    if (isNaN(vmid)) {
      res.status(400).json({ error: 'Invalid VMID' });
      return;
    }
    const loc = await proxmox.findGuestLocation(vmid);
    if (!loc) {
      res.status(404).json({ error: `VMID ${vmid} not found in cluster` });
      return;
    }
    await proxmox.ensureGuestStarted(loc.node, vmid, loc.type);
    const ha = await proxmox.ensureHaResource(vmid, loc.type, 'started');
    const ipAddress =
      loc.type === 'qemu'
        ? await proxmox.pollVmIp(loc.node, vmid, 12)
        : await proxmox.pollLxcIp(loc.node, vmid, 12, 1500);

    res.status(200).json({
      success: true,
      vmid,
      node: loc.node,
      type: loc.type,
      status: 'running',
      ipAddress: ipAddress || null,
      haEnabled: ha.haEnabled,
      haError: ha.haError ?? null,
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to start/HA guest', details: err?.message });
  }
});

/**
 * Synchronous Provisioning Endpoint (kept for Docker & backward compatibility)
 */
app.post('/api/provision', async (req: Request, res: Response) => {
  try {
    const { username, challenge, envVars } = req.body;

    if (!challenge) {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = challenge.runtimeType || 'PROXMOX_CT';
    const targetNode = challenge.proxmoxNode || process.env.PROXMOX_DEFAULT_NODE || 'pms1';
    const templateId = challenge.templateId ? parseInt(challenge.templateId, 10) : 101;
    const { rawSubdomain, containerName } = buildSubdomainAndName(username, challenge);

    console.log(
      `[ChallengeHoste] Sync Provisioning for ${username} (Runtime: ${runtimeType}, TargetNode: ${targetNode}, Template: ${templateId}, AuthMode: ${proxmox.getAuthModeLabel()})...`
    );

    if (runtimeType === 'PROXMOX_CT') {
      const internalPort =
        challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 3000);
      const result = await proxmox.provisionLxc(targetNode, templateId, containerName, {
        cores: challenge.cpuCores || 1,
        memoryMB: challenge.ramMB || 1024,
        diskGB: challenge.diskGB || 8,
        storagePool: challenge.storagePool || 'local-lvm',
        sourceNode: challenge.templateNode || undefined,
        enableHa: true,
        internalPort,
        connectionType: challenge.connectionType || 'HTTP',
      });

      res
        .status(200)
        .json(formatProxmoxProvisionPayload('PROXMOX_CT', result, challenge, rawSubdomain, containerName));
      return;
    }

    if (runtimeType === 'PROXMOX_VM') {
      const internalPort =
        challenge.internalPort || (challenge.connectionType === 'SSH' ? 22 : 80);
      const result = await proxmox.provisionVm(targetNode, templateId, containerName, {
        cores: challenge.cpuCores || 2,
        memoryMB: challenge.ramMB || 2048,
        diskGB: challenge.diskGB || 20,
        storagePool: challenge.storagePool || 'local-lvm',
        sourceNode: challenge.templateNode || undefined,
        enableHa: true,
        internalPort,
        connectionType: challenge.connectionType || 'HTTP',
      });

      res
        .status(200)
        .json(formatProxmoxProvisionPayload('PROXMOX_VM', result, challenge, rawSubdomain, containerName));
      return;
    }

    const internalPort = challenge.internalPort || 3000;
    const vm5Ip = (process.env.VM5_HOST_IP || '192.168.200.15').trim();
    const dockerResult = await docker.spawnContainer({
      image: challenge.dockerImage || 'bkimminich/juice-shop:v16.0.0',
      containerName,
      internalPort,
      subdomain: rawSubdomain,
      ctfDomain,
      traefikNetwork,
      memoryLimitMB: challenge.ramMB || 512,
      cpuQuota: (challenge.cpuCores || 1) * 50000,
      hostIp: vm5Ip,
      envVars: envVars && typeof envVars === 'object' ? envVars : undefined,
    });

    await waitForServiceReady({
      targets: [
        { host: containerName, port: internalPort },
        { host: vm5Ip, port: dockerResult.hostPort },
      ],
      connectionType: challenge.connectionType || 'HTTP',
      timeoutMs: 25_000,
      intervalMs: 1000,
    }).catch(() => false);

    res.status(200).json({
      success: true,
      runtimeType: 'DOCKER',
      vmid: null,
      proxmoxNode: null,
      ipAddress: vm5Ip,
      hostUrl: dockerResult.hostUrl,
      connectionUrl: dockerResult.hostUrl,
      containerId: dockerResult.containerId,
      containerName,
      subdomain: rawSubdomain,
      internalPort: dockerResult.hostPort,
    });
  } catch (err: any) {
    const rawDetail =
      err?.response?.data?.errors
        ? JSON.stringify(err.response.data.errors)
        : err?.response?.data || err?.message || String(err);
    console.error('[ChallengeHoste] Provisioning error:', rawDetail);
    res.status(500).json({
      error: 'Provisioning failed on ChallengeHoste / Proxmox',
      details: typeof rawDetail === 'string' ? rawDetail : JSON.stringify(rawDetail),
      authMode: proxmox.getAuthModeLabel(),
    });
  }
});

/**
 * Main Deprovisioning Endpoint:
 * Removes from HA, stops & purges VM / CT (including disks) in Proxmox or removes Docker container
 */
app.post('/api/deprovision', async (req: Request, res: Response) => {
  try {
    const { vmid, proxmoxNode, runtimeType, containerId, containerName } = req.body;

    // Cancel any running async job matching this VMID/containerName
    for (const job of provisionJobs.values()) {
      if (
        job.status === 'PROVISIONING' &&
        ((vmid && job.vmid === Number(vmid)) || (containerName && job.containerName === containerName))
      ) {
        job.cancelled = true;
      }
    }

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

    res.status(200).json({ success: true, message: 'Instance removed from HA, stopped, and purged from disk' });
  } catch (err: any) {
    console.error('[ChallengeHoste] Deprovision error:', err?.message || err);
    res.status(500).json({ error: 'Failed to deprovision instance', details: err?.message });
  }
});

/**
 * Verification Command Execution Endpoints (Method 2 AUTO_CHECK: EXEC_COMMAND)
 */
app.post('/api/docker/:containerId/exec', async (req: Request, res: Response) => {
  try {
    const { containerId } = req.params;
    const { command, timeoutMs } = req.body as { command?: string; timeoutMs?: number };
    if (!containerId || !command || !String(command).trim()) {
      res.status(400).json({ error: 'Missing containerId or command' });
      return;
    }
    const result = await docker.execCommand(
      containerId,
      String(command),
      typeof timeoutMs === 'number' ? Math.min(20000, Math.max(1000, timeoutMs)) : 10000
    );
    res.status(200).json(result);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to execute verification command in Docker container', details: err?.message });
  }
});

app.post('/api/guests/:vmid/exec', async (req: Request, res: Response) => {
  try {
    const vmid = parseInt(req.params.vmid, 10);
    const { command, timeoutMs } = req.body as { command?: string; timeoutMs?: number };
    if (isNaN(vmid) || !command || !String(command).trim()) {
      res.status(400).json({ error: 'Missing valid vmid or command' });
      return;
    }
    const result = await proxmox.execVmCommand(
      vmid,
      String(command),
      typeof timeoutMs === 'number' ? Math.min(25000, Math.max(1000, timeoutMs)) : 12000
    );
    res.status(200).json(result);
  } catch (err: any) {
    const msg = err?.message || 'Failed to execute verification command in VM';
    const statusCode = msg.includes('vetëm për QEMU VM') ? 400 : 500;
    res.status(statusCode).json({ error: msg, details: msg });
  }
});

const server = app.listen(PORT, () => {
  console.log(`🚀 [ChallengeHoste Orchestrator] Running on port ${PORT}`);
  proxmox
    .getDiagnosticStatus()
    .then((diag) => {
      if (diag.connected) {
        console.log(
          `✅ [ChallengeHoste] Proxmox VE connected (${diag.baseUrl}, auth=${diag.authMode}, nodes=[${diag.nodes.join(', ')}])`
        );
      } else {
        console.error(
          `❌ [ChallengeHoste] Proxmox VE NOT connected (${diag.baseUrl}, auth=${diag.authMode}): ${diag.error}`
        );
      }
    })
    .catch(() => null);
});

// Allow long-running sync requests up to 65 minutes if ever called synchronously
server.requestTimeout = 65 * 60 * 1000;
server.headersTimeout = 66 * 60 * 1000;
