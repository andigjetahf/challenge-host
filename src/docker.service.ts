import Docker from 'dockerode';
import * as net from 'net';
import { PassThrough } from 'stream';

export interface DockerSpawnOptions {
  image: string;
  containerName: string;
  internalPort: number;
  subdomain: string;
  ctfDomain: string;
  traefikNetwork: string;
  cpuQuota?: number;
  memoryLimitMB?: number;
  hostIp?: string;
  envVars?: Record<string, string>;
}

export class DockerService {
  private docker: Docker;
  private hostIp: string;

  constructor(socketPath = '/var/run/docker.sock') {
    this.docker = new Docker({ socketPath });
    this.hostIp = (process.env.VM5_HOST_IP || '192.168.200.15').trim();
  }

  /**
   * Collect TCP ports already published by existing Docker containers on VM5.
   */
  private async getUsedDockerPorts(): Promise<Set<number>> {
    const used = new Set<number>([80, 443, 2375, 5050, 8080]);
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

  /**
   * Find a free TCP port on the host in the given range, avoiding existing Docker bindings.
   */
  private async findFreePort(start = 20000, end = 29999): Promise<number> {
    const usedDockerPorts = await this.getUsedDockerPorts();

    for (let i = 0; i < 60; i++) {
      const port = Math.floor(Math.random() * (end - start + 1)) + start;
      if (usedDockerPorts.has(port)) continue;

      const freeInContainer = await new Promise<boolean>((resolve) => {
        const srv = net.createServer();
        srv.once('error', () => resolve(false));
        srv.once('listening', () => srv.close(() => resolve(true)));
        srv.listen(port, '0.0.0.0');
      });
      if (freeInContainer) return port;
    }

    let candidate = start;
    while (usedDockerPorts.has(candidate) && candidate < end) {
      candidate++;
    }
    return candidate;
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
   * Spawn a Docker container and expose it directly on a random host port (http://<hostIp>:<hostPort>)
   * so students can reach it immediately without DNS (*.ctf.local).
   */
  async spawnContainer(opts: DockerSpawnOptions): Promise<{
    containerId: string;
    hostUrl: string;
    hostPort: number;
  }> {
    const { image, containerName, internalPort, subdomain, ctfDomain, traefikNetwork } = opts;
    const resolvedHostIp = opts.hostIp || this.hostIp;

    try {
      await this.docker.getImage(image).inspect();
    } catch {
      console.log(`[DockerService] Pulling image ${image}...`);
      await this.ensureImage(image);
    }

    const hostPort = await this.findFreePort(20000, 29999);
    console.log(
      `[DockerService] Spawning ${containerName} -> ${resolvedHostIp}:${hostPort} (container port ${internalPort})`
    );

    const labels: Record<string, string> = {
      'traefik.enable': 'true',
      [`traefik.http.routers.${containerName}.rule`]: `Host(\`${subdomain}.${ctfDomain}\`)`,
      [`traefik.http.routers.${containerName}.entrypoints`]: 'web',
      [`traefik.http.services.${containerName}.loadbalancer.server.port`]: String(internalPort),
      'traefik.docker.network': traefikNetwork,
    };

    const envList = opts.envVars
      ? Object.entries(opts.envVars)
          .filter(([k, v]) => k && v !== undefined && v !== null)
          .map(([k, v]) => `${k}=${v}`)
      : undefined;

    const container = await this.docker.createContainer({
      Image: image,
      name: containerName,
      ...(envList && envList.length > 0 ? { Env: envList } : {}),
      Labels: labels,
      ExposedPorts: {
        [`${internalPort}/tcp`]: {},
      },
      HostConfig: {
        RestartPolicy: { Name: 'unless-stopped' },
        Memory: (opts.memoryLimitMB || 512) * 1024 * 1024,
        CpuQuota: opts.cpuQuota || 50000,
        PortBindings: {
          [`${internalPort}/tcp`]: [{ HostIp: '0.0.0.0', HostPort: String(hostPort) }],
        },
        NetworkMode: traefikNetwork,
      },
      NetworkingConfig: {
        EndpointsConfig: {
          [traefikNetwork]: {},
        },
      },
    });

    await container.start();
    const info = await container.inspect();
    const hostUrl = `http://${resolvedHostIp}:${hostPort}`;

    return { containerId: info.Id, hostUrl, hostPort };
  }

  async destroyContainer(containerIdOrName: string): Promise<void> {
    try {
      const container = this.docker.getContainer(containerIdOrName);
      try {
        await container.stop({ t: 5 });
      } catch {
        // already stopped
      }
      await container.remove({ force: true });
    } catch (err: any) {
      if (!err?.message?.includes('No such container')) {
        console.warn(`[DockerService] Error destroying container ${containerIdOrName}:`, err?.message);
      }
    }
  }

  async execCommand(
    containerIdOrName: string,
    command: string,
    timeoutMs = 10000
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const container = this.docker.getContainer(containerIdOrName);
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

      stream.on('error', (err: Error) => {
        clearTimeout(timer);
        reject(err);
      });

      if (isTty) {
        stream.on('data', (chunk: Buffer) => outChunks.push(Buffer.from(chunk)));
        stream.on('end', finish);
        stream.on('close', finish);
      } else {
        const outStream = new PassThrough();
        const errStream = new PassThrough();
        outStream.on('data', (chunk: Buffer) => outChunks.push(Buffer.from(chunk)));
        errStream.on('data', (chunk: Buffer) => errChunks.push(Buffer.from(chunk)));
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
