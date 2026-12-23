import Docker from 'dockerode';
import { PassThrough } from 'stream';

export interface DockerSpawnOptions {
  image: string;
  containerName: string;
  internalPort: number;
  labsNetwork: string;
  labsSubnet?: string;
  cpuCores?: number;
  memoryLimitMB?: number;
  hostIp?: string;
  envVars?: Record<string, string>;
  extraCaps?: string[];
}

const SAFE_CAP_ALLOWLIST = new Set(['CHOWN', 'SETUID', 'SETGID', 'NET_BIND_SERVICE']);
const SAFE_ENV_KEY_RE = /^[A-Z_][A-Z0-9_]{0,63}$/;
// Lista e variablave të rrezikshme që mund të injektojnë biblioteka/kod në runtime.
const DANGEROUS_ENV_KEYS = new Set([
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'NODE_OPTIONS',
  'PYTHONPATH',
  'PERL5OPT',
  'RUBYOPT',
]);
const DEFAULT_ALLOWED_IMAGES = ['bkimminich/juice-shop:v16.0.0', 'jwt-casino:v1.0'];
const STUDENT_CONTAINER_PREFIX = 'ctf-';
const MAX_EXEC_STDOUT_BYTES = 8000;
const MAX_EXEC_STDERR_BYTES = 4000;
const DOCKER_IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._\-\/:@]{1,200}$/;

// Parazgjedhje e sigurt: nëse DOCKER_ALLOWED_IMAGES mungon në .env, lejohen vetëm imazhet zyrtare.
function parseAllowedImages(raw?: string): Set<string> {
  if (raw && raw.trim()) {
    const list = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length > 0) return new Set(list);
  }
  return new Set(DEFAULT_ALLOWED_IMAGES);
}

export class DockerService {
  private docker: Docker;
  private hostIp: string;
  private maxMemoryMB: number;
  private maxCpus: number;
  private pidsLimit: number;
  private allowedImages: Set<string>;
  private reservedPorts = new Set<number>();
  private portAllocMutex: Promise<void> = Promise.resolve();

  constructor(socketPath = '/var/run/docker.sock') {
    this.docker = new Docker({ socketPath });
    this.hostIp = (process.env.VM5_HOST_IP || '192.168.200.15').trim();
    this.maxMemoryMB = Math.max(256, parseInt(process.env.MAX_CONTAINER_RAM_MB || '2048', 10));
    this.maxCpus = Math.max(1, parseInt(process.env.MAX_CONTAINER_CPUS || '2', 10));
    this.pidsLimit = Math.max(64, parseInt(process.env.CONTAINER_PIDS_LIMIT || '256', 10));
    this.allowedImages = parseAllowedImages(process.env.DOCKER_ALLOWED_IMAGES);
  }

  // Mutex around host port selection so concurrent container spawns never pick the same 20000-29999 port before bind.
  private async withPortLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.portAllocMutex;
    let release!: () => void;
    this.portAllocMutex = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  /**
   * Ensures the isolated bridge network (`enable_icc=false`) exists before spawning labs.
   */
  async ensureIsolatedNetwork(networkName: string, subnet = '172.30.0.0/22'): Promise<void> {
    try {
      await this.docker.getNetwork(networkName).inspect();
      return;
    } catch {
      // Create isolated network
    }

    await this.docker.createNetwork({
      Name: networkName,
      Driver: 'bridge',
      CheckDuplicate: true,
      IPAM: {
        Config: [{ Subnet: subnet }],
      },
      Options: {
        'com.docker.network.bridge.enable_icc': 'false',
        'com.docker.network.bridge.enable_ip_masquerade': 'true',
        'com.docker.network.bridge.name': 'br-ctflabs',
      },
    });
    console.log(`[DockerService] Created isolated network ${networkName} (${subnet}, enable_icc=false)`);
  }

  private assertStudentContainerName(containerNameOrId: string): string {
    const clean = String(containerNameOrId || '').trim();
    if (!clean) {
      throw new Error('Missing container identifier');
    }
    return clean;
  }

  // Kufiri i sigurisë: lejon operacionet vetëm mbi kontejnerë me prefiks `ctf-` DHE label `ctf.managed=true`.
  private async assertIsManagedStudentContainer(containerIdOrName: string): Promise<Docker.Container> {
    const target = this.assertStudentContainerName(containerIdOrName);
    const container = this.docker.getContainer(target);
    const info = await container.inspect();
    const rawName = String(info?.Name || '').replace(/^\/+/, '');
    const isManagedLabel = info?.Config?.Labels?.['ctf.managed'] === 'true';
    if (!rawName.startsWith(STUDENT_CONTAINER_PREFIX) || !isManagedLabel) {
      throw new Error(`Refusing operation on non-managed container: "${rawName}"`);
    }
    return container;
  }

  private async getUsedDockerPorts(): Promise<Set<number>> {
    const used = new Set<number>([80, 443, 2375, 5050, 8080]);
    for (const p of this.reservedPorts) {
      used.add(p);
    }
    try {
      const containers = await this.docker.listContainers({ all: true });
      for (const c of containers) {
        if (Array.isArray(c.Ports)) {
          for (const p of c.Ports) {
            if (typeof p.PublicPort === 'number') {
              used.add(p.PublicPort);
            }
          }
        }
      }
    } catch {
      // ignore
    }
    return used;
  }

  private async allocateFreePort(start = 20000, end = 29999): Promise<number> {
    return this.withPortLock(async () => {
      const usedDockerPorts = await this.getUsedDockerPorts();

      for (let i = 0; i < 80; i++) {
        const port = Math.floor(Math.random() * (end - start + 1)) + start;
        if (!usedDockerPorts.has(port)) {
          this.reservedPorts.add(port);
          return port;
        }
      }

      for (let candidate = start; candidate <= end; candidate++) {
        if (!usedDockerPorts.has(candidate)) {
          this.reservedPorts.add(candidate);
          return candidate;
        }
      }

      throw new Error(`No free host TCP port available in range ${start}-${end}`);
    });
  }

  async ensureImage(image: string): Promise<void> {
    return new Promise((resolve, reject) => {
      this.docker.pull(image, (err: Error | null, stream: NodeJS.ReadableStream) => {
        if (err) return reject(err);
        this.docker.modem.followProgress(stream, (followErr: Error | null) => {
          if (followErr) return reject(followErr);
          resolve();
        });
      });
    });
  }

  /**
   * Spawn a hardened Docker container on the isolated `ctf_labs_net` bridge (ICC disabled)
   * and publish a dedicated port on 20000:29999 for CT 118 LabProxy access.
   */
  async spawnContainer(opts: DockerSpawnOptions): Promise<{
    containerId: string;
    hostUrl: string;
    hostPort: number;
    containerIp?: string;
  }> {
    const { image, containerName, internalPort, labsNetwork, labsSubnet } = opts;
    if (!containerName.startsWith(STUDENT_CONTAINER_PREFIX)) {
      throw new Error(`Student container name must start with "${STUDENT_CONTAINER_PREFIX}"`);
    }
    if (!DOCKER_IMAGE_RE.test(image)) {
      throw new Error(`Invalid Docker image name: "${image}"`);
    }
    if (this.allowedImages && !this.allowedImages.has(image)) {
      throw new Error(`Docker image "${image}" is not in DOCKER_ALLOWED_IMAGES`);
    }
    if (!Number.isInteger(internalPort) || internalPort < 1 || internalPort > 65535) {
      throw new Error(`Invalid internalPort: ${internalPort}`);
    }

    const resolvedHostIp = opts.hostIp || this.hostIp;
    await this.ensureIsolatedNetwork(labsNetwork, labsSubnet);

    try {
      await this.docker.getImage(image).inspect();
    } catch {
      console.log(`[DockerService] Image ${image} not found locally, pulling...`);
      try {
        await this.ensureImage(image);
      } catch (pullErr: any) {
        // Local images without a registry slash (e.g. jwt-casino:v1.0) are built directly on CT 119
        // rather than pulled from Docker Hub, so surface an actionable local build hint instead of 404.
        const isLocalImageName = !image.includes('/');
        if (isLocalImageName) {
          throw new Error(
            `Local Docker image "${image}" is missing on CT 119. Build it on CT 119 (e.g. docker build -t ${image} ../JWTCasino) before starting this lab.`
          );
        }
        throw pullErr;
      }
    }

    const hostPort = await this.allocateFreePort(20000, 29999);
    const boundedRamMB = Math.min(this.maxMemoryMB, Math.max(128, Math.floor(opts.memoryLimitMB || 512)));
    const boundedCpus = Math.min(this.maxCpus, Math.max(0.25, Number(opts.cpuCores || 0.5)));
    const cpuQuota = Math.round(boundedCpus * 100_000);

    const safeCapAdd = Array.isArray(opts.extraCaps)
      ? Array.from(
          new Set(
            opts.extraCaps
              .map((c) => String(c || '').trim().toUpperCase())
              .filter((c) => SAFE_CAP_ALLOWLIST.has(c))
          )
        )
      : [];

    const envList = opts.envVars
      ? Object.entries(opts.envVars)
          .filter(
            ([k, v]) =>
              SAFE_ENV_KEY_RE.test(k) &&
              !DANGEROUS_ENV_KEYS.has(k.toUpperCase()) &&
              v !== undefined &&
              v !== null
          )
          .map(([k, v]) => `${k}=${String(v)}`)
      : undefined;

    console.log(
      `[DockerService] Spawning hardened ${containerName} (${image}) -> ${resolvedHostIp}:${hostPort} (internal ${internalPort}, net=${labsNetwork}, capDrop=ALL, capAdd=[${safeCapAdd.join(',')}], ram=${boundedRamMB}MB, cpu=${boundedCpus})`
    );

    let createdContainer: Docker.Container | null = null;
    try {
      createdContainer = await this.docker.createContainer({
        Image: image,
        name: containerName,
        ...(envList && envList.length > 0 ? { Env: envList } : {}),
        Labels: {
          'ctf.managed': 'true',
          'ctf.network': labsNetwork,
        },
        ExposedPorts: {
          [`${internalPort}/tcp`]: {},
        },
        HostConfig: {
          RestartPolicy: { Name: 'no' },
          Memory: boundedRamMB * 1024 * 1024,
          MemorySwap: boundedRamMB * 1024 * 1024,
          CpuPeriod: 100_000,
          CpuQuota: cpuQuota,
          PidsLimit: this.pidsLimit,
          CapDrop: ['ALL'],
          ...(safeCapAdd.length > 0 ? { CapAdd: safeCapAdd } : {}),
          SecurityOpt: ['no-new-privileges:true'],
          PortBindings: {
            [`${internalPort}/tcp`]: [{ HostIp: '0.0.0.0', HostPort: String(hostPort) }],
          },
          NetworkMode: labsNetwork,
        },
        NetworkingConfig: {
          EndpointsConfig: {
            [labsNetwork]: {},
          },
        },
      });

      await createdContainer.start();
      const info = await createdContainer.inspect();
      const containerIp =
        String(info?.NetworkSettings?.Networks?.[labsNetwork]?.IPAddress || '').trim() || undefined;
      const hostUrl = `http://${resolvedHostIp}:${hostPort}`;
      return { containerId: info.Id, hostUrl, hostPort, containerIp };
    } catch (err) {
      if (createdContainer) {
        await createdContainer.remove({ force: true }).catch(() => null);
      }
      throw err;
    } finally {
      this.reservedPorts.delete(hostPort);
    }
  }

  async destroyContainer(containerIdOrName: string): Promise<void> {
    let container: Docker.Container;
    try {
      container = await this.assertIsManagedStudentContainer(containerIdOrName);
    } catch (err: any) {
      const msg = String(err?.message || '');
      if (err?.statusCode === 404 || msg.toLowerCase().includes('no such container')) {
        return;
      }
      throw err;
    }

    try {
      await container.stop({ t: 5 });
    } catch (stopErr: any) {
      const msg = String(stopErr?.message || '');
      if (!msg.includes('already stopped') && !msg.toLowerCase().includes('no such container')) {
        console.warn(`[DockerService] Stop warning for ${containerIdOrName}:`, msg);
      }
    }

    try {
      await container.remove({ force: true });
    } catch (rmErr: any) {
      const msg = String(rmErr?.message || '');
      if (rmErr?.statusCode === 404 || msg.toLowerCase().includes('no such container')) {
        return;
      }
      throw rmErr;
    }
  }

  async getContainerStats(containerIdOrName: string): Promise<{
    cpuPercent: number;
    memoryMB: number;
    memoryLimitMB: number;
  } | null> {
    try {
      const container = await this.assertIsManagedStudentContainer(containerIdOrName);
      const stats = (await container.stats({ stream: false })) as Docker.ContainerStats;
      const cpuDelta =
        stats.cpu_stats.cpu_usage.total_usage - stats.precpu_stats.cpu_usage.total_usage;
      const systemDelta =
        stats.cpu_stats.system_cpu_usage - stats.precpu_stats.system_cpu_usage;
      const numCpus =
        stats.cpu_stats.online_cpus ?? stats.cpu_stats.cpu_usage.percpu_usage?.length ?? 1;
      const cpuPercent = systemDelta > 0 ? (cpuDelta / systemDelta) * numCpus * 100 : 0;
      const memoryMB = stats.memory_stats.usage / (1024 * 1024);
      const memoryLimitMB = stats.memory_stats.limit / (1024 * 1024);
      return {
        cpuPercent: Math.round(cpuPercent * 100) / 100,
        memoryMB: Math.round(memoryMB * 100) / 100,
        memoryLimitMB: Math.round(memoryLimitMB * 100) / 100,
      };
    } catch {
      return null;
    }
  }

  async execCommand(
    containerIdOrName: string,
    command: string,
    timeoutMs = 10000
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const container = await this.assertIsManagedStudentContainer(containerIdOrName);
    const info = await container.inspect();
    const isTty = Boolean(info?.Config?.Tty);

    const exec = await container.exec({
      Cmd: ['/bin/sh', '-c', command],
      AttachStdout: true,
      AttachStderr: true,
      Tty: isTty,
    });

    const stream = await exec.start({ hijack: true, stdin: false });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outLen = 0;
    let errLen = 0;

    // Cap captured stdout/stderr chunk buffers so noisy commands cannot exhaust orchestrator memory.
    const pushBounded = (arr: Buffer[], currentLen: number, chunk: Buffer, limit: number): number => {
      if (currentLen >= limit) return currentLen;
      const buf = Buffer.from(chunk);
      const remaining = limit - currentLen;
      if (buf.length <= remaining) {
        arr.push(buf);
        return currentLen + buf.length;
      }
      arr.push(buf.subarray(0, remaining));
      return limit;
    };

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        try {
          (stream as any).destroy?.();
        } catch {
          // ignore
        }
        reject(new Error(`Docker exec timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      const finish = () => {
        clearTimeout(timer);
        resolve();
      };

      const fail = (err: Error) => {
        clearTimeout(timer);
        try {
          (stream as any).destroy?.();
        } catch {
          // ignore
        }
        reject(err);
      };

      stream.on('error', fail);

      if (isTty) {
        stream.on('data', (chunk: Buffer) => {
          outLen = pushBounded(outChunks, outLen, chunk, MAX_EXEC_STDOUT_BYTES);
        });
        stream.on('end', finish);
        stream.on('close', finish);
      } else {
        const outStream = new PassThrough();
        const errStream = new PassThrough();
        outStream.on('error', () => {});
        errStream.on('error', () => {});
        outStream.on('data', (chunk: Buffer) => {
          outLen = pushBounded(outChunks, outLen, chunk, MAX_EXEC_STDOUT_BYTES);
        });
        errStream.on('data', (chunk: Buffer) => {
          errLen = pushBounded(errChunks, errLen, chunk, MAX_EXEC_STDERR_BYTES);
        });
        (this.docker as any).modem.demuxStream(stream, outStream, errStream);
        stream.on('end', finish);
        stream.on('close', finish);
      }
    });

    const inspectData = await exec.inspect();
    const exitCode = typeof inspectData.ExitCode === 'number' ? inspectData.ExitCode : -1;

    return {
      exitCode,
      stdout: Buffer.concat(outChunks).toString('utf8').slice(0, 4000),
      stderr: Buffer.concat(errChunks).toString('utf8').slice(0, 2000),
    };
  }
}
