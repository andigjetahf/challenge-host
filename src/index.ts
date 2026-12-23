import express, { NextFunction, Request, Response } from 'express';
import dotenv from 'dotenv';
import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { DockerService } from './docker.service';
import { waitForServiceReady } from './readiness';

dotenv.config();

const app = express();
const PORT = parseInt(process.env.PORT || '5050', 10);
const CHALLENGE_HOST_SECRET = process.env.CHALLENGE_HOST_SECRET?.trim() || '';
const LABS_NETWORK = (process.env.DOCKER_LABS_NETWORK || 'ctf_labs_net').trim();
const LABS_SUBNET = (process.env.DOCKER_LABS_SUBNET || '172.30.0.0/22').trim();
const HOST_IP = (process.env.VM5_HOST_IP || '192.168.200.15').trim();

if (!CHALLENGE_HOST_SECRET) {
  console.warn(
    '[SECURITY_AUDIT] CHALLENGE_HOST_SECRET is not set — all /api/* requests will be rejected until configured.'
  );
}

app.use(express.json({ limit: '512kb' }));

// Hash both inputs first so timingSafeEqual always compares fixed 32-byte digests (no length leak).
function constantTimeSecretMatch(provided: string, expected: string): boolean {
  const hashA = createHash('sha256').update(provided, 'utf8').digest();
  const hashB = createHash('sha256').update(expected, 'utf8').digest();
  return timingSafeEqual(hashA, hashB);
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
        service: 'challenge-host',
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
        service: 'challenge-host',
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

const docker = new DockerService(process.env.DOCKER_SOCKET || '/var/run/docker.sock');

// Kthen 403 Forbidden kur refuzohet një kontejner i pa-menaxhuar nga platforma.
function resolveDockerErrorStatus(message: string): number {
  return message.includes('non-managed container') || message.includes('non-student container')
    ? 403
    : 500;
}

function buildSubdomainAndName(username: string | undefined, challenge: any) {
  const randomSuffix = randomBytes(3).toString('hex');
  const slugPart = String(challenge?.slug || challenge?.id || 'lab').slice(0, 12);
  const rawSubdomain = `${username || 'user'}-${slugPart}-${randomSuffix}`
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 58);
  const containerName = `ctf-${rawSubdomain || 'lab'}`;
  return { rawSubdomain: rawSubdomain || 'lab', containerName };
}

app.get('/health', (_req: Request, res: Response) => {
  res.status(200).json({
    status: 'ok',
    service: 'challenge-host-docker',
    labsNetwork: LABS_NETWORK,
  });
});

/**
 * Docker-only synchronous provisioning.
 * Proxmox CT/VM requests must go to CT 131 (proxmox-orchestrator).
 */
app.post('/api/provision', async (req: Request, res: Response) => {
  try {
    const { username, challenge, envVars } = req.body || {};

    if (!challenge || typeof challenge !== 'object') {
      res.status(400).json({ error: 'Missing challenge specification' });
      return;
    }

    const runtimeType = String(challenge.runtimeType || 'DOCKER').toUpperCase();
    if (runtimeType !== 'DOCKER') {
      res.status(400).json({
        error: `CT 119 challenge-host handles DOCKER runtime only (got ${runtimeType}). Route Proxmox labs to CT 131.`,
      });
      return;
    }

    const { rawSubdomain, containerName } = buildSubdomainAndName(username, challenge);
    const internalPort = Number(challenge.internalPort || 3000);
    const dockerImage = String(challenge.dockerImage || 'bkimminich/juice-shop:v16.0.0').trim();

    const dockerResult = await docker.spawnContainer({
      image: dockerImage,
      containerName,
      internalPort,
      labsNetwork: LABS_NETWORK,
      labsSubnet: LABS_SUBNET,
      memoryLimitMB: Number(challenge.ramMB || 512),
      cpuCores: Number(challenge.cpuCores || 1),
      hostIp: HOST_IP,
      envVars: envVars && typeof envVars === 'object' ? envVars : undefined,
      extraCaps: Array.isArray(challenge.extraCaps) ? challenge.extraCaps : undefined,
    });

    // Probe the container's ctf_labs_net IP directly from inside Docker (permitted by DOCKER-USER orch_net rules)
    // to avoid bridge hairpinning issues against HOST_IP:hostPort before returning to CT 118.
    const readinessTargets = dockerResult.containerIp
      ? [{ host: dockerResult.containerIp, port: internalPort }]
      : [{ host: HOST_IP, port: dockerResult.hostPort }];

    await waitForServiceReady({
      targets: readinessTargets,
      connectionType: challenge.connectionType || 'HTTP',
      timeoutMs: 25_000,
      intervalMs: 1000,
    }).catch(() => false);

    res.status(200).json({
      success: true,
      runtimeType: 'DOCKER',
      vmid: null,
      proxmoxNode: null,
      ipAddress: HOST_IP,
      hostUrl: dockerResult.hostUrl,
      connectionUrl: dockerResult.hostUrl,
      containerId: dockerResult.containerId,
      containerName,
      subdomain: rawSubdomain,
      internalPort: dockerResult.hostPort,
    });
  } catch (err: any) {
    console.error('[CT 119] Docker provisioning error:', err?.message || err);
    res.status(500).json({
      error: 'Docker provisioning failed on CT 119 challenge-host',
      details: err?.message || String(err),
    });
  }
});

app.post('/api/deprovision', async (req: Request, res: Response) => {
  try {
    const { containerId, containerName } = req.body || {};
    const target = containerId || containerName;
    if (!target) {
      res.status(400).json({ error: 'Missing containerId or containerName' });
      return;
    }

    await docker.destroyContainer(String(target));
    res.status(200).json({
      success: true,
      message: 'Docker container stopped and removed',
    });
  } catch (err: any) {
    console.error('[CT 119] Deprovision error:', err?.message || err);
    const msg = String(err?.message || '');
    const status = resolveDockerErrorStatus(msg);
    res.status(status).json({ error: 'Failed to deprovision Docker container', details: msg });
  }
});

app.get('/api/docker/:containerId/stats', async (req: Request, res: Response) => {
  try {
    const { containerId } = req.params;
    const stats = await docker.getContainerStats(containerId);
    if (!stats) {
      res.status(404).json({ error: 'Container stats unavailable' });
      return;
    }
    res.status(200).json(stats);
  } catch (err: any) {
    res.status(500).json({ error: 'Failed to read container stats', details: err?.message });
  }
});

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
    const msg = String(err?.message || '');
    const status = resolveDockerErrorStatus(msg);
    res.status(status).json({
      error: 'Failed to execute verification command in Docker container',
      details: msg,
    });
  }
});

const server = app.listen(PORT, () => {
  console.log(`🚀 [CT 119 challenge-host (Docker-Only)] Running on port ${PORT} (network=${LABS_NETWORK})`);
  docker
    .ensureIsolatedNetwork(LABS_NETWORK, LABS_SUBNET)
    .catch((err) => console.warn('[CT 119] Isolated network check warning:', err?.message));
});

server.requestTimeout = 3 * 60 * 1000;
server.headersTimeout = 30 * 1000;

const shutdown = (signal: string): void => {
  console.log(`[CT 119] Received ${signal}. Shutting down gracefully...`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
